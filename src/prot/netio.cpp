#include "netio.h"
#include "multimsg.h"
#include "dns/resolver.h"
#include "misc/config.h"
#include "misc/util.h"
#include "misc/net.h"
#include "misc/defer.h"
#include "hook/hook.h"

#include <unistd.h>
#include <sys/ioctl.h>
//glibc的netinet/tcp.h中tcp_info缺少tcpi_segs_out等新字段，与linux/tcp.h又不能共存，按平台二选一
#if __linux__
#include <linux/tcp.h>
#else
#include <netinet/tcp.h>
#endif
#include <assert.h>
#include <errno.h>
#include <stdlib.h>

#if __APPLE__
#include <sys/ucred.h>
#include <sys/un.h>
#include <netinet/tcp_var.h>
#endif

SocketRWer::SocketRWer(int fd, const sockaddr_storage* src, std::shared_ptr<IRWerCallback> cb):RWer(fd, std::move(cb)){
    setEvents(RW_EVENT::READ);
    stats = RWerStats::Connected;
    handleEvent = (void (Ep::*)(RW_EVENT))&SocketRWer::defaultHE;
    if(src) {
        addrs.emplace(*src);
    }else {
        sockaddr_storage addr{};
        socklen_t len = sizeof(addr);
        if(getpeername(fd, (sockaddr *)&addr, &len)){
            LOGE("getpeername error <%d>: %s\n", getFd(), strerror(errno));
            return;
        }
        PadUnixPath(&addr, len);
        addrs.push(addr);
        src = &addrs.front();
    }
    if(src->ss_family == AF_UNIX) {
        protocol = Protocol::UNIX;
    } else {
        int type = 0;
        socklen_t len = sizeof(type);
        if(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) < 0) {
            LOGE("getsockopt SO_TYPE error for %d: %s\n", fd, strerror(errno));
        } else if(type == SOCK_STREAM) {
            protocol = Protocol::TCP;
        } else if(type == SOCK_DGRAM) {
            protocol = Protocol::UDP;
        } else {
            LOGE("unknown socket type %d for %d\n", type, fd);
        }
    }
}

Protocol getRawProtocol(const char* proto) {
    if(strcmp(proto, "udp") == 0) {
        return Protocol::UDP;
    } else if(strcmp(proto, "icmp") == 0) {
        return Protocol::ICMP;
    } else if(strcmp(proto, "quic") == 0) {
        return Protocol::QUIC;
    } else if(strcmp(proto, "unix") == 0) {
        return Protocol::UNIX;
    }
    return Protocol::TCP;
}

SocketRWer::SocketRWer(const Destination& dest, std::shared_ptr<IRWerCallback> cb):
            RWer(std::move(cb)), port(dest.addr.port), protocol(getRawProtocol(dest.addr.protocol))
{
    strcpy(this->hostname, dest.addr.hostname);
    if(dest.assign_src[0] != '\0') {
        BindInfo src_bind{};
        if(parseBind(dest.assign_src, &src_bind)){
            LOGE("Invalid assign_src format: %s\n", dest.assign_src);
        }else{
            assign_src = std::make_unique<sockaddr_storage>();
            if(storage_aton(src_bind.hostname, src_bind.port, assign_src.get()) != 1) {
                LOGE("Invalid assign_src address: %s\n", src_bind.hostname);
                assign_src.reset(nullptr);
            }
        }
    }
    if(dest.resolved_addr.ss_family == AF_INET || dest.resolved_addr.ss_family == AF_INET6){
        sockaddr_storage addr = dest.resolved_addr;
        ((sockaddr_in6*)&addr)->sin6_port = htons(dest.addr.port);
        addrs.emplace(addr);
        if(opt.ech_mode == Disable || dest.addr.system_resolve) {
            stats = RWerStats::Connecting;
            dns_job = AddJob([this]{connect();}, 0, 0);
            return;
        }
        //ech配置按域名取自HTTPS RR，与地址无关，连接前须查得
        stats = RWerStats::Resolving;
        dns_job = AddJob([this]{
            query_host(this->hostname, SocketRWer::Dnscallback, shared_from_this(), QECHRES);
        }, 0, 0);
        return;
    }
    stats = RWerStats::Resolving;
    if(dest.addr.system_resolve){
        //这里使用job,因为shared_from_this不能在构造函数里面用
        dns_job = AddJob([this]{
            query_host(this->hostname, SocketRWer::Dnscallback, shared_from_this(), QARES | QAAAARES | RAWRESOLVER);
        }, 0, 0);
    }else{
        dns_job = AddJob([this]{
            query_host(this->hostname, SocketRWer::Dnscallback, shared_from_this());
        }, 0, 0);
    }
}

SocketRWer::SocketRWer(const sockaddr_storage& addr, Protocol protocol, std::shared_ptr<IRWerCallback> cb):
            RWer(std::move(cb)) {
    addrs.push(addr);
    stats = RWerStats::Connecting;
    this->protocol = protocol;
    Addr server;
    storage2Addr(&addr, &server);
    strcpy(hostname, server.hostname);
    port = server.port;
    connect();
}

SocketRWer::~SocketRWer() {
}

void SocketRWer::Dnscallback(const Host_Result& result) {
    std::shared_ptr<SocketRWer> rwer = std::static_pointer_cast<SocketRWer>(result.param);
    HOOK_BPF(rwer, result.error, result.addrs);
    rwer->resolved_time = getmtime();
    if(rwer->flags & RWER_CLOSING){
        return;
    }
    if(!rwer->addrs.empty()){
        //指定IP直连的ech补查：地址已定，查询失败不阻断，ech_config留空由apply_ech降级
        if(result.error == 0){
            rwer->ech_config = result.ech;
        }
        rwer->stats = RWerStats::Connecting;
        return rwer->connect();
    }
    if (result.error) {
        return rwer->ErrorHE(DNS_FAILED, result.error);
    }
    if(result.addrs.empty()){
        return rwer->ErrorHE(DNS_FAILED, 0);
    }
    rwer->ech_config = result.ech;

    for(const auto& i: result.addrs){
        sockaddr_in6 *addr6 = (sockaddr_in6*)&i;
        addr6->sin6_port = htons(rwer->port);
        rwer->addrs.push(i);
    }
    rwer->stats = RWerStats::Connecting;
    rwer->connect();
}

void SocketRWer::connectFailed(int error) {
    HOOK_BPF(this, hostname, port, protocol, error);
    if(stats == RWerStats::Resolving || addrs.empty()) {
        //指定ip的连接如果dns(ech)失败会走到这里
        return ErrorHE(CONNECT_FAILED, error);
    }
    RcdBlock(hostname, addrs.front());
    addrs.pop();
    if(getFd() >= 0){
        setFd(-1);
    }
    if(addrs.empty()) {
        //we have tried all addresses.
        return ErrorHE(CONNECT_FAILED, error);
    }
    stats = RWerStats::Connecting;
    this->connect();
}

void SocketRWer::connect() {
    if(stats != RWerStats::Connecting) {
        return;
    }
    assert(!addrs.empty());
    const auto& addr = addrs.front();
    HOOK_BPF(this, hostname, port, protocol);
    const sockaddr_storage* assign_src = nullptr;
    if(this->assign_src && geteuid() == 0 && isLocalIp(&addr)){
        assign_src = this->assign_src.get();
    }
    if(protocol == Protocol::TCP) {
        int fd = Connect(&addr, SOCK_STREAM, assign_src);
        if (fd < 0) {
            con_failed_job = UpdateJob(std::move(con_failed_job),
                                       ([this, error = errno]{connectFailed(error);}), 0);
            return;
        }
        setFd(fd);
        setEvents(RW_EVENT::WRITE);
        handleEvent = (void (Ep::*)(RW_EVENT)) &SocketRWer::waitconnectHE;
        con_failed_job = UpdateJob(std::move(con_failed_job),
                                   [this]{connectFailed(ETIMEDOUT);}, 10000);
    } else if(protocol == Protocol::QUIC) {
        int fd = Connect(&addr, SOCK_DGRAM, nullptr);
        if (fd < 0) {
            con_failed_job = UpdateJob(std::move(con_failed_job),
                                       ([this, error = errno]{connectFailed(error);}), 0);
            return;
        }
        setFd(fd);
        setEvents(RW_EVENT::WRITE);
        handleEvent = (void (Ep::*)(RW_EVENT)) &SocketRWer::waitconnectHE;
        con_failed_job = UpdateJob(std::move(con_failed_job),
                                   [this]{connectFailed(ETIMEDOUT);}, 10000);
    } else if(protocol == Protocol::UDP) {
        int fd = Connect(&addr, SOCK_DGRAM, assign_src);
        if (fd < 0) {
            con_failed_job = UpdateJob(std::move(con_failed_job),
                                       ([this, error = errno]{connectFailed(error);}), 0);
            return;
        }
        setFd(fd);
        connected(addr);
    } else if(protocol == Protocol::ICMP) {
        int fd = IcmpSocket(&addr, 0);
        if (fd > 0) {
            setFd(fd);
            connected(addr);
            return;
        }
        //clear id, icmp header should be generated by user.
        ((sockaddr_in6*)&addr)->sin6_port = 0;
        fd = IcmpSocket(&addr, 1);
        if (fd > 0) {
            setFd(fd);
            connected(addr);
            return;
        }
        con_failed_job = UpdateJob(std::move(con_failed_job),
                                   ([this, error = errno]{connectFailed(error);}), 0);
        return;
    } else {
        LOGF("Unknow protocol: %d\n", protocol);
    }
}

void SocketRWer::connected(const sockaddr_storage& addr) {
    HOOK_BPF(this, hostname, port, protocol, addr, resolved_time);
    con_failed_job.reset(nullptr);
    setEvents(RW_EVENT::READWRITE);
    stats = RWerStats::Connected;
    handleEvent = (void (Ep::*)(RW_EVENT))&SocketRWer::defaultHE;
    if(auto cb = std::dynamic_pointer_cast<ISocketCallback>(callback.lock()); cb) {
        cb->connectCB(addr, resolved_time);
    }
}

void SocketRWer::SetCallback(std::shared_ptr<IRWerCallback> cb) {
    RWer::SetCallback(std::move(cb));
    if(addrs.empty()) {
        //quic 迁移期间地址队列可能暂时为空
        return;
    }
    if(auto sockcb = std::dynamic_pointer_cast<ISocketCallback>(callback.lock()); sockcb && IsConnected()) {
        sockcb->connectCB(addrs.front(), resolved_time);
    }
}

#if 0
void SocketRWer::SetConnectCB(std::function<void(const sockaddr_storage&, uint32_t)> cb) {
    if(IsConnected()){
        cb(addrs.front(), resolved_time);
    } else {
        connectCB = std::move(cb);
    }
}
#endif

void SocketRWer::waitconnectHE(RW_EVENT events) {
    if (!!(events & RW_EVENT::ERROR) || !!(events & RW_EVENT::READEOF)) {
        con_failed_job =
                UpdateJob(std::move(con_failed_job),
                          ([this, error = checkSocket(__PRETTY_FUNCTION__ )]{
                              connectFailed(error);
                          }), 0);
        return;
    }
    if (!!(events & RW_EVENT::WRITE)) {
        assert(!addrs.empty());
        connected(addrs.front());
    }
}

Addr SocketRWer::getSrc() const {
    Addr src{};
    if(getFd() < 0) {
        snprintf(src.hostname, sizeof(src.hostname), "<null>");
        return src;
    }
    if(hostname[0]) {
        // connect (me -> peer)
        sockaddr_storage myaddr;
        socklen_t addr_len = sizeof(myaddr);
        if(getsockname(getFd(), (sockaddr*)&myaddr, &addr_len)){
            LOGE("failed to getsockname <%d>: %s\n", getFd(), strerror(errno));
            snprintf(src.hostname, sizeof(src.hostname), "<null>");
        } else {
            PadUnixPath(&myaddr, addr_len);
            storage2Addr(&myaddr, &src);
        }
    } else {
        // bind (peer -> me)
        sockaddr_storage peer{};
        if(addrs.empty()) {
            socklen_t addr_len = sizeof(peer);
            if(getpeername(getFd(), (sockaddr*)&peer, &addr_len)){
                LOGE("failed to getpeername <%d>: %s\n", getFd(), strerror(errno));
                snprintf(src.hostname, sizeof(src.hostname), "<null>");
            } else {
                PadUnixPath(&peer, addr_len);
                storage2Addr(&peer, &src);
            }
        } else {
            peer = addrs.front();
            storage2Addr(&peer, &src);
        }
        if(peer.ss_family == AF_UNIX){
#if defined(SO_PEERCRED)
            struct ucred cred;
            socklen_t len = sizeof(struct ucred);
            if(getsockopt(getFd(), SOL_SOCKET, SO_PEERCRED, &cred, &len)){
                LOGE("Failed to get cred: %s\n", strerror(errno));
            }else{
                snprintf(src.hostname + strlen(src.hostname), sizeof(src.hostname) - strlen(src.hostname),
                    ",uid=%d,pid=%d", cred.uid, cred.pid);
            }
#else
#ifdef LOCAL_PEERCRED
            struct xucred cred;
            socklen_t credLen = sizeof(cred);
            if(getsockopt(getFd(), SOL_LOCAL, LOCAL_PEERCRED, &cred, &credLen)){
                LOGE("Failed to get cred <%d>: %s\n", getFd(), strerror(errno));
            }else{
                snprintf(src.hostname + strlen(src.hostname), sizeof(src.hostname) - strlen(src.hostname),
                    ",uid=%d", cred.cr_uid);
            }
#endif
#ifdef LOCAL_PEERPID
            pid_t pid;
            socklen_t pid_size = sizeof(pid);
            if(getsockopt(getFd(), SOL_LOCAL, LOCAL_PEERPID, &pid, &pid_size)){
                LOGE("failed to call LOCAL_PEERPID <%d>: %s\n", getFd(), strerror(errno));
            } else {
                snprintf(src.hostname + strlen(src.hostname), sizeof(src.hostname) - strlen(src.hostname),
                    ",pid=%d", pid);
            }
#endif
#endif
        }
    }
    return src;
}

Addr SocketRWer::getDst() const {
    Addr dst{};
    if(protocol != Protocol::NONE) {
        strcpy(dst.protocol, protstr(protocol));
    }
    if(hostname[0]) {
        // connect (me -> peer)
        if(addrs.empty()) {
            strcpy(dst.protocol, protstr(protocol));
            strcpy(dst.hostname, hostname);
            dst.port = port;
        } else {
            storage2Addr(&addrs.front(), &dst);
        }
    } else {
        // bind (peer -> me)
        if(getFd() < 0) {
            snprintf(dst.hostname, sizeof(dst.hostname), "<null>");
            return dst;
        }
        sockaddr_storage myaddr;
        socklen_t addr_len = sizeof(myaddr);
        if(getsockname(getFd(), (sockaddr*)&myaddr, &addr_len)){
            LOGE("failed to getsockname <%d>: %s\n", getFd(), strerror(errno));
            snprintf(dst.hostname, sizeof(dst.hostname), "<null>");
        } else {
            PadUnixPath(&myaddr, addr_len);
            storage2Addr(&myaddr, &dst);
        }
    }
    return dst;
}


NetStat SocketRWer::getNetStat() {
    NetStat ns{};
    if(protocol != Protocol::TCP || getFd() < 0) {
        return ns;
    }
#if __linux__
    struct tcp_info info{};
    socklen_t len = sizeof(info);
    if(getsockopt(getFd(), IPPROTO_TCP, TCP_INFO, &info, &len) == 0) {
        ns.rtt_us = info.tcpi_rtt;
        ns.tx_pkts = info.tcpi_segs_out;
        ns.rx_pkts = info.tcpi_segs_in;
        ns.lost_pkts = info.tcpi_total_retrans;
    }
#elif __APPLE__
    struct tcp_connection_info info{};
    socklen_t len = sizeof(info);
    if(getsockopt(getFd(), IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &len) == 0) {
        ns.rtt_us = (uint64_t)info.tcpi_srtt * 1000;
        ns.tx_pkts = info.tcpi_txpackets;
        ns.rx_pkts = info.tcpi_rxpackets;
        ns.lost_pkts = info.tcpi_txretransmitpackets;
    }
#endif
    return ns;
}

void SocketRWer::dump_status(Dumper dp, void *param) {
    if(hostname[0]) {
        dp(param, "SocketRWer <%d> (%s %s): rlen: %zu, wlen: %zu, stats: %d, event: %s, %s, cb: %ld\n",
           getFd(), hostname, dumpAddr(getDst()).c_str(),
           rlength(0), wbuff.length(), (int)stats, events_string[(int)getEvents()],
           dumpNetStat(getNetStat()).c_str(), callback.use_count());
    } else {
        dp(param, "SocketRWer <%d> (%s -> %s): rlen: %zu, wlen: %zu, stats: %d, event: %s, %s, cb: %ld\n",
           getFd(), dumpAddr(getSrc()).c_str(), dumpAddr(getDst()).c_str(),
           rlength(0), wbuff.length(), (int)stats, events_string[(int)getEvents()],
           dumpNetStat(getNetStat()).c_str(), callback.use_count());
    }
}

/*
ssize_t SocketRWer::Write(const void* buff, size_t len, uint64_t){
    if(len == 0){
        assert(flags & RWER_SHUTDOWN);
        shutdown(getFd(), SHUT_WR);
        return 0;
    }
    return write(getFd(), buff, len);
}
 */

size_t StreamRWer::rlength(uint64_t) {
    return rb.length();
}

void StreamRWer::ConsumeRData(uint64_t id) {
    assert(!(flags & RWER_READING));
    flags |= RWER_READING;
    defer([this]{ flags &= ~RWER_READING;});
    if(auto cb = callback.lock(); rb.length() && cb){
        Buffer wb = rb.get();
        assert(wb.len != 0);
        wb.id = id;
        rb.consume(cb->readCB(std::move(wb)));
    }
    if(rb.cap() == 0){
        LOGD(DRWER, "[%d] cap is full, stop reading\n", getFd());
        delEvents(RW_EVENT::READ);
    }
    if(isEof() && rb.length() == 0 && (flags & RWER_EOFDELIVED) == 0){
        if(auto cb = callback.lock(); cb) {
            cb->readCB({nullptr, id});
            flags |= RWER_EOFDELIVED;
        }
    }
}

void StreamRWer::ReadData() {
    while(true) {
        size_t left = rb.cap();
        if (left <= 0) {
            break;
        }
        size_t want = std::min((size_t)BUF_LEN * 2, left);
        auto room = rb.tailRoom(0);
        ssize_t ret;
        if(!room.empty()){
            ret = read(getFd(), room.data(), std::min(want, room.size()));
            if (ret > 0) {
                rb.tailPush(ret);
                continue;
            }
        }else{
            Buffer bb{want};
            ret = read(getFd(), bb.mutable_data(), want);
            if (ret > 0) {
                bb.truncate(ret);
                rb.put(std::move(bb));
                continue;
            }
        }
        LOGD(DRWER, "stream read %d: len: %zd, ret: %zd, cb: %ld\n", getFd(), left, ret, callback.use_count());
        if (ret == 0) {
            stats = RWerStats::ReadEOF;
            delEvents(RW_EVENT::READ);
            break;
        } else if (errno == EAGAIN) {
            break;
        }
        ErrorHE(SOCKET_ERR, errno);
        return;
    }
    ConsumeRData(0);
}

size_t PacketRWer::rlength(uint64_t) {
    return 0;
}

ssize_t PacketRWer::cap(uint64_t) {
    return wlen < MAX_BUF_LEN ? (ssize_t)(MAX_BUF_LEN - wlen) : 0;
}

bool PacketRWer::drained() {
    return wbuff.empty();
}

void PacketRWer::ConsumeRData(uint64_t) {
}

ssize_t PacketRWer::Write(std::set<uint64_t>& writed_list) {
    if(wbuff.empty()) {
        return 0;
    }else if(wbuff.size() == 1) {
        auto bb = wbuff.begin();
        int ret  = 0;
        if(bb->len > 0) {
            ret = write(getFd(), bb->data(), bb->len);
            if(ret < 0) {
                send_failed++;
            }else{
                tx_pkts++;
            }
            LOGD(DRWER, "write %d: len: %zd, ret: %d\n", getFd(), bb->len, ret);
        }else{
            LOGD(DRWER, "ignore zero buffer: %p\n", bb->data());
        }
        // ignore error, udp is unreliable
        writed_list.emplace(bb->id);
        wbuff.clear();
        wlen = 0;
        return ret;
    } else {
        static iovec iovs[IOV_MAX];
        size_t iovcnt = 0;
        for (const auto &bb: wbuff) {
            iovs[iovcnt++] = iovec{(void *) bb.data(), bb.len};
            if (iovcnt >= IOV_MAX) {
                break;
            }
        }
        ssize_t ret = writem(getFd(), iovs, (int)iovcnt);
        size_t len = 0;
        if (ret <= 0) {
            LOGD(DRWER, "writem %d: iovs: %zd, ret: %zd\n", getFd(), iovcnt, ret);
            return ret;
        }
        tx_pkts += ret;
        auto it = wbuff.begin();
        for(size_t i = 0; i < (size_t)ret; i++) {
            assert(iovs[i].iov_len <= it->len);
            writed_list.emplace(it->id);
            len += iovs[i].iov_len;
            wlen -= iovs[i].iov_len;
            if(it->len == iovs[i].iov_len) {
                it = wbuff.erase(it);
            }else {
                it->reserve(iovs[i].iov_len);
                break;
            }
        }
        LOGD(DRWER, "writem %d: iovs: %zd, ret: %zd/%zd\n", getFd(), iovcnt, ret, len);
        return (ssize_t)len;
    }
}

void PacketRWer::ReadData() {
    assert(!(flags & RWER_READING));
    flags |= RWER_READING;
    defer([this]{ flags &= ~RWER_READING;});

    static Block blk(IOV_MAX * BUF_LEN);
    static iovec iov[IOV_MAX];
    //readm收包后会把iov_len改写为实际收到的长度，每次调用必须重填
    for(size_t i = 0; i < IOV_MAX; i++) {
        iov[i].iov_base = (char*)blk.data() + i * BUF_LEN;
        iov[i].iov_len = BUF_LEN;
    }
    ssize_t ret = readm(getFd(), iov, IOV_MAX);
    if (ret > 0) {
        rx_pkts += ret;
    }
    LOGD(DRWER, "packet readm %d: iovcnt: %zd, ret: %zd, cb: %ld\n", getFd(), (size_t)IOV_MAX, ret, callback.use_count());
    if (ret > 0) {
        auto cb = callback.lock();
        if (!cb) {
            return;
        }
        for (ssize_t i = 0; i < ret; i++) {
            if (cb->readCB({(char*)iov[i].iov_base, iov[i].iov_len}) == 0) {
                delEvents(RW_EVENT::READ);
                return;
            }
        }
    } else if (ret == 0) {
        stats = RWerStats::ReadEOF;
        delEvents(RW_EVENT::READ);
        if(auto cb = callback.lock(); cb) {
            cb->readCB(nullptr);
            flags |= RWER_EOFDELIVED;
        }
    } else if (errno != EAGAIN) {
        ErrorHE(SOCKET_ERR, errno);
    }
}

void PacketRWer::Send(Buffer&& bb) {
    assert((flags & RWER_SHUTDOWN) == 0);
    if(bb.len == 0){
        flags |= RWER_SHUTDOWN;
    } else if(wlen + bb.len > MAX_BUF_LEN){
        LOGE("ERROR packet wbuff overflow, drop packet: %d, id: %" PRIu64 ", len: %zd, wlen: %zd\n",
             getFd(), bb.id, bb.len, wlen);
        send_failed++;
        return;
    }
    addEvents(RW_EVENT::WRITE);
    LOGD(DRWER, "push to packet wbuff %d: id: %" PRIu64", len: %zd, refs: %zd, wlen: %zd\n",
        getFd(), bb.id, bb.len, bb.refs(), wlen);
    wlen += bb.len;
    wbuff.emplace_back(std::move(bb));
}

NetStat PacketRWer::getNetStat() {
    return {0, tx_pkts, rx_pkts, send_failed};
}
