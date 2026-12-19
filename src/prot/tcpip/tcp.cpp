#include "common/common.h"
#include "tcp.h"
#include "prot/rwer.h"
#include "misc/net.h"

#include <stdlib.h>
#include <time.h>

#include <algorithm>
#include <string>

/*


                              +---------+ ---------\      active OPEN
                              |  CLOSED |            \    -----------
                              +---------+<---------\   \   create TCB
                                |     ^              \   \  snd SYN
                   passive OPEN |     |   CLOSE        \   \
                   ------------ |     | ----------       \   \
                    create TCB  |     | delete TCB         \   \
                                V     |                      \   \
                              +---------+            CLOSE    |    \
                              |  LISTEN |          ---------- |     |
                              +---------+          delete TCB |     |
                   rcv SYN      |     |     SEND              |     |
                  -----------   |     |    -------            |     V
 +---------+      snd SYN,ACK  /       \   snd SYN          +---------+
 |         |<-----------------           ------------------>|         |
 |   SYN   |                    rcv SYN                     |   SYN   |
 |   RCVD  |<-----------------------------------------------|   SENT  |
 |         |                    snd ACK                     |         |
 |         |------------------           -------------------|         |
 +---------+   rcv ACK of SYN  \       /  rcv SYN,ACK       +---------+
   |           --------------   |     |   -----------
   |                  x         |     |     snd ACK
   |                            V     V
   |  CLOSE                   +---------+
   | -------                  |  ESTAB  |
   | snd FIN                  +---------+
   |                   CLOSE    |     |    rcv FIN
   V                  -------   |     |    -------
 +---------+          snd FIN  /       \   snd ACK          +---------+
 |  FIN    |<-----------------           ------------------>|  CLOSE  |
 | WAIT-1  |------------------                              |   WAIT  |
 +---------+          rcv FIN  \                            +---------+
   | rcv ACK of FIN   -------   |                            CLOSE  |
   | --------------   snd ACK   |                           ------- |
   V        x                   V                           snd FIN V
 +---------+                  +---------+                   +---------+
 |FINWAIT-2|                  | CLOSING |                   | LAST-ACK|
 +---------+                  +---------+                   +---------+
   |                rcv ACK of FIN |                 rcv ACK of FIN |
   |  rcv FIN       -------------- |    Timeout=2MSL -------------- |
   |  -------              x       V    ------------        x       V
    \ snd ACK                 +---------+delete TCB         +---------+
     ------------------------>|TIME WAIT|------------------>| CLOSED  |
                              +---------+                   +---------+

 */

#define TCP_WSCALE   9u

#ifdef SPROXY_FAKE_CLOCK
extern "C" uint64_t sproxy_fake_now_ms();
static inline uint32_t tcp_now_ms() {
    return (uint32_t)sproxy_fake_now_ms();
}
#else
static inline uint32_t tcp_now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)(ts.tv_sec * 1000ull + ts.tv_nsec / 1000000);
}
#endif

static void SendAck(std::weak_ptr<TcpStatus> status);
static void CloseProc(std::shared_ptr<TcpStatus> status, std::shared_ptr<const Ip> pac, Buffer&& bb);
static void DefaultProc(std::shared_ptr<TcpStatus> status, std::shared_ptr<const Ip> pac, Buffer&& bb);
static void rto_timeout(std::weak_ptr<TcpStatus> status_);
#define GetWeak(ptr) std::weak_ptr<std::remove_reference<decltype(*(ptr))>::type>(ptr)

ssize_t Cap(std::shared_ptr<TcpStatus> status) {
    if(status->state != TCP_ESTABLISHED && status->state != TCP_CLOSE_WAIT){
        return 0;
    }
    assert(nobefore(status->sent_seq, status->recv_ack));
    uint32_t in_flight = status->sent_seq - status->recv_ack;
    ssize_t cwnd_avail = (ssize_t)status->cwnd - (ssize_t)in_flight;
    ssize_t rwnd_avail = (ssize_t)((uint32_t)status->window << status->recv_wscale) - (ssize_t)in_flight;
    return std::max(std::min(cwnd_avail, rwnd_avail), (ssize_t)0);
}

void consumeData(std::shared_ptr<TcpStatus> status) {
    if(status->rbuf.length() > 0 || (status->flags & TCP_FIN_RECVD)){
        SendAck(status);
    }
}

static size_t bufleft(std::shared_ptr<TcpStatus> status) {
    return status->rbuf.cap();
}

static void tcpSend(std::shared_ptr<TcpStatus> status, std::shared_ptr<Ip> pac, Buffer& bb) {
    auto send_raw = [status](std::shared_ptr<Ip> pac, Buffer& bb) {
        if(status->ts_enable) {
            uint32_t ts_now = tcp_now_ms();
            if (ts_now == 0) {
                ts_now = 1;
            }
            pac->tcp->settimestamp(ts_now, status->ts_recent);
        }
        pac->tcp->padoptions();
        // 填充 GSO 参数
        GsoInfo gso;
        gso.l4_hdrlen = sizeof(tcphdr) + pac->tcp->tcpoptlen;
        gso.csum_offset = 16;
        gso.gso_size = status->mss;
#if __linux__
        if (status->flags & TUN_GSO_OFFLOAD && status->mss > 0 && bb.len > status->mss) {
            gso.gso_type = (pac->getsrc().ss_family == AF_INET6)
                ? VIRTIO_NET_HDR_GSO_TCPV6
                : VIRTIO_NET_HDR_GSO_TCPV4;
        }
#endif
        status->sendCB(pac, Buffer(bb), gso);
    };
    size_t len = bb.len;
    if(len == 0) {
        send_raw(pac, bb);
        return;
    }
    size_t max_seg = len;
    if (status->flags & TUN_GSO_OFFLOAD) {
        max_seg = std::min(max_seg, (size_t)16000);
    } else if (status->mss > 0) {
        max_seg = std::min(max_seg, (size_t)status->mss);
    }
    if(len <= max_seg) {
        send_raw(pac, bb);
        return;
    }
    uint32_t base_seq = pac->tcp->getseq();
    uint8_t flag = pac->tcp->getflag();
    size_t offset = 0;
    while(offset < len) {
        size_t seg_len = std::min(max_seg, len - offset);
        auto seg_pac = MakeIp(pac);
        uint8_t seg_flag = flag;
        if((flag & (TH_PUSH | TH_FIN)) && offset + seg_len < len) {
            seg_flag &= ~(TH_PUSH | TH_FIN);
        }
        seg_pac->tcp->setseq(base_seq + offset)->setflag(seg_flag);
        Buffer seg_bb{(const char*)bb.data() + offset, seg_len, bb.id};
        send_raw(seg_pac, seg_bb);
        offset += seg_len;
    }
}

class pkgLogger{
    const char* msg;
    uint32_t left = 0;
    uint32_t right = 0;
    size_t count = 0;
    bool has_range = false;
public:
    explicit pkgLogger(const char* msg): msg(msg) {
    }
    void add(uint32_t seq, uint32_t len) {
        if(!has_range) {
            left = seq;
            right = seq + len;
            count = 1;
            has_range = true;
            return;
        }
        if(right == seq){
            right = seq + len;
            count++;
            return;
        }
        LOGD(DVPN, "%s %u - %u (%zd)\n", msg, left, right, count);
        left = seq;
        right = seq + len;
        count = 1;
    }
    ~pkgLogger() {
        if(has_range) {
            LOGD(DVPN, "%s %u - %u (%zd)\n", msg, left, right, count);
        }
    }
};

struct SackSummary {
    bool has_sack = false;
    bool has_dsack = false;
    uint32_t bytes = 0;
    uint32_t high = 0;
};

static uint32_t current_rto_ms(const std::shared_ptr<TcpStatus>& status) {
    uint32_t base = std::max(status->rto, RTO_MIN);
    uint32_t shift = status->rto_factor > 1 ? std::min(status->rto_factor - 1, 10u) : 0;
    uint64_t val = (uint64_t)base << shift;
    return (uint32_t)std::min<uint64_t>(val, RTO_MAX);
}

static void clear_retrans_state(const std::shared_ptr<TcpStatus>& status) {
    status->sent_list.clear();
    status->sack.reset();
    status->rto_job.reset(nullptr);
    status->retrans_job.reset(nullptr);
    status->keepalive_job.reset(nullptr);
    status->in_fast_recovery = false;
    status->retrans_high = 0;
    status->dupack = 0;
}

// 读取已清洗合并的 SACK 链表摘要（不变式：ack <= left < right <= sent_seq，严格递增无重叠）
static SackSummary sack_summary(const Sack* sack) {
    SackSummary s;
    for (const Sack* cur = sack; cur != nullptr; cur = cur->next) {
        s.has_sack = true;
        s.bytes += cur->right - cur->left;
        s.high = cur->right;
    }
    return s;
}

// 过滤无效/越界 SACK，按相对 ack 偏移排序并合并重叠区间（同时识别 DSACK）
static SackSummary sanitize_sack(SackPtr& pkt_sack, uint32_t ack, uint32_t sent_seq) {
    uint32_t win = after(sent_seq, ack) ? (sent_seq - ack) : 0;
    bool has_dsack = false;
    Sack* raw = pkt_sack.release();
    Sack* sorted = nullptr;
    while (raw != nullptr) {
        Sack* cur = raw;
        raw = raw->next;
        cur->next = nullptr;
        if (!after(cur->right, cur->left)) {
            free(cur);
            continue;
        }
        if (noafter(cur->right, ack)) {
            if (noafter(cur->left, ack)) {
                has_dsack = true;
            }
            free(cur);
            continue;
        }
        if (win == 0 || (cur->right - ack) > win) {
            free(cur);
            continue;
        }
        if (noafter(cur->left, ack)) {
            has_dsack = true;
            cur->left = ack;
        }
        uint32_t loff = cur->left - ack;
        Sack** pos = &sorted;
        while (*pos != nullptr && ((*pos)->left - ack) < loff) {
            pos = &(*pos)->next;
        }
        cur->next = *pos;
        *pos = cur;
    }
    Sack* head = nullptr;
    Sack* tail = nullptr;
    while (sorted != nullptr) {
        Sack* cur = sorted;
        sorted = sorted->next;
        cur->next = nullptr;
        if (tail == nullptr) {
            head = tail = cur;
        } else if ((cur->left - ack) <= (tail->right - ack)) {
            if ((cur->right - ack) > (tail->right - ack)) {
                tail->right = cur->right;
            }
            free(cur);
        } else {
            tail->next = cur;
            tail = cur;
        }
    }
    pkt_sack.reset(head);
    SackSummary info = sack_summary(head);
    info.has_dsack = has_dsack;
    return info;
}

static bool is_range_sacked(const Sack* sack, uint32_t start, uint32_t end) {
    for (const Sack* s = sack; s != nullptr; s = s->next) {
        if (noafter(s->left, start) && nobefore(s->right, end)) {
            return true;
        }
        if (after(s->left, start)) {
            break;
        }
    }
    return false;
}

static bool resend_data_range(const std::shared_ptr<TcpStatus>& status, tcp_sent& it,
                              uint32_t start, uint32_t end, pkgLogger& logger) {
    uint32_t base_seq = it.pac->tcp->getseq();
    uint32_t tail_seq = base_seq + it.bb.len;
    if (before(start, base_seq)) {
        start = base_seq;
    }
    if (after(end, tail_seq)) {
        end = tail_seq;
    }
    if (!before(start, end)) {
        return false;
    }
    size_t len = end - start;
    auto pac = MakeIp(it.pac);
    uint8_t flag = it.pac->tcp->getflag();
    if ((flag & TH_PUSH) && end != tail_seq) {
        flag &= ~TH_PUSH;
    }
    pac->tcp
        ->setseq(start)
        ->setack(status->want_seq)
        ->setwindow(bufleft(status) >> status->send_wscale)
        ->setflag(flag);
    Buffer bb{(const char*)it.bb.data() + (start - base_seq), len, it.bb.id};
    tcpSend(status, pac, bb);
    logger.add(start, len);
    status->retransmits++;
    it.retransmitted = true;
    return true;
}

static void resend_ctrl_pkt(const std::shared_ptr<TcpStatus>& status, tcp_sent& it, pkgLogger& logger) {
    auto pac = MakeIp(it.pac);
    // RFC 7323 §2.2：SYN 段的窗口字段不得右移 send_wscale
    uint32_t win = (it.pac->tcp->getflag() & TH_SYN)
                       ? (uint32_t)std::min<size_t>(bufleft(status), UINT16_MAX)
                       : (uint32_t)(bufleft(status) >> status->send_wscale);
    pac->tcp
        ->setack(status->want_seq)
        ->setwindow(win);
    Buffer bb(nullptr);
    tcpSend(status, pac, bb);
    logger.add(it.pac->tcp->getseq(), 0);
    status->retransmits++;
    it.retransmitted = true;
}

// 快重传：有 SACK 时仅重传 [retrans_high, sack_high) 之间的空洞（不碰尾部），无 SACK 时仅重传最早 1 个 MSS
static void fast_retransmit(std::weak_ptr<TcpStatus> status_) {
    if (status_.expired()) {
        return;
    }
    auto status = status_.lock();
    if (status->state == TCP_CLOSE || status->sent_list.empty() || !status->in_fast_recovery) {
        return;
    }
    status->dupack = 0;
    if (before(status->retrans_high, status->recv_ack)) {
        status->retrans_high = status->recv_ack;
    }
    SackSummary sinfo = sack_summary(status->sack.get());
    uint32_t budget = std::max(status->ssthresh, (uint32_t)status->mss);
    uint32_t upper_limit = sinfo.has_sack
                               ? sinfo.high
                               : (status->sent_list.front().bb.len == 0
                                      ? (status->recv_ack + 1)
                                      : (status->recv_ack + status->mss));
    pkgLogger logger("resent");
    bool sent_any = false;

    for (auto& it : status->sent_list) {
        uint32_t seq = it.pac->tcp->getseq();
        if (it.bb.len == 0) {
            if ((it.pac->tcp->getflag() & (TH_SYN | TH_FIN))
                && before(seq, upper_limit)
                && !after(status->retrans_high, seq)
                && !is_range_sacked(status->sack.get(), seq, seq + 1))
            {
                resend_ctrl_pkt(status, it, logger);
                status->retrans_high = seq + 1;
                sent_any = true;
            }
            continue;
        }
        if (nobefore(seq, upper_limit) || budget == 0) {
            break;
        }
        uint32_t next = seq + it.bb.len;
        uint32_t limit = before(next, upper_limit) ? next : upper_limit;
        uint32_t cursor = after(seq, status->retrans_high) ? seq : status->retrans_high;
        Sack* cur = status->sack.get();
        while (before(cursor, limit) && cur && budget > 0) {
            if (noafter(cur->right, cursor)) {
                cur = cur->next;
                continue;
            }
            if (before(cursor, cur->left)) {
                uint32_t gap_end = before(limit, cur->left) ? limit : cur->left;
                uint32_t send_len = std::min<uint32_t>(gap_end - cursor, budget);
                if (resend_data_range(status, it, cursor, cursor + send_len, logger)) {
                    status->retrans_high = cursor + send_len;
                    budget -= send_len;
                    sent_any = true;
                }
                cursor += send_len;
            } else {
                cursor = cur->right;
                cur = cur->next;
            }
        }
        if (before(cursor, limit) && budget > 0) {
            uint32_t send_len = std::min<uint32_t>(limit - cursor, budget);
            if (resend_data_range(status, it, cursor, cursor + send_len, logger)) {
                status->retrans_high = cursor + send_len;
                budget -= send_len;
                sent_any = true;
            }
        }
    }
    if (sent_any) {
        status->fast_retransmits++;
    }
    if (!status->rto_job && !status->sent_list.empty()) {
        status->rto_job = UpdateJob(std::move(status->rto_job),
                                    [status_] { rto_timeout(status_); },
                                    current_rto_ms(status));
    }
}

static void rto_timeout(std::weak_ptr<TcpStatus> status_) {
    if (status_.expired()) {
        return;
    }
    auto status = status_.lock();
    if (status->state == TCP_CLOSE || status->sent_list.empty()) {
        return;
    }
    if (status->rto_factor > RTO_FACTOR_MAX) {
        LOGE("%s timeout: %d, reset connection\n", storage_ntoa(&status->src), status->rto_factor);
        SendRst(status);
        status->errCB(MakeIp(IPPROTO_TCP, &status->src, &status->dst), CONNECT_AGED);
        return;
    }
    LOG("%s rto timeout: %d[%d], rtt: %d, resent packet\n",
        storage_ntoa(&status->src), status->rto, status->rto_factor, status->srtt);
    status->rto_factor++;
    status->rto_timeouts++;
    uint32_t in_flight = after(status->sent_seq, status->recv_ack) ? (status->sent_seq - status->recv_ack) : 0;
    status->ssthresh = std::max(in_flight / 2, 2 * (uint32_t)status->mss);
    status->cwnd = status->mss;
    status->in_fast_recovery = false;
    status->retrans_high = 0;
    status->dupack = 0;
    status->sack.reset();
    status->retrans_job.reset(nullptr);

    pkgLogger logger("resent");
    auto& front = status->sent_list.front();
    if (front.bb.len == 0) {
        resend_ctrl_pkt(status, front, logger);
    } else {
        uint32_t seq = front.pac->tcp->getseq();
        uint32_t next = seq + front.bb.len;
        uint32_t start = after(seq, status->recv_ack) ? seq : status->recv_ack;
        uint32_t end = start + std::min<uint32_t>(next - start, status->mss);
        resend_data_range(status, front, start, end, logger);
    }
    status->rto_job = UpdateJob(std::move(status->rto_job),
                                [status_] { rto_timeout(status_); },
                                current_rto_ms(status));
}

static void PendPkg(std::shared_ptr<TcpStatus> status, std::shared_ptr<Ip> pac, Buffer&& bb, bool track_ack = false) {
    tcpSend(status, pac, bb);
    status->tx_packets++;
    status->tx_bytes += bb.len;
    uint8_t flags = pac->tcp->getflag();
    if ((flags & TH_RST) || (flags == TH_ACK && bb.len == 0 && !track_ack)) {
        return;
    }
    if (status->sent_list.empty()) {
        //说明之前没有开启rto重传，就在这里开启
        status->rto_job = UpdateJob(std::move(status->rto_job),
                                    [status_ = GetWeak(status)] { rto_timeout(status_); },
                                    current_rto_ms(status));
    }
    status->sent_list.emplace_back(tcp_sent{pac, tcp_now_ms(), false, std::move(bb)});
}

void KeepAlive(std::weak_ptr<TcpStatus> status_) {
    if(status_.expired()){
        return;
    }
    auto status = status_.lock();
    if(status->state != TCP_ESTABLISHED && status->state != TCP_CLOSE_WAIT){
        return;
    }
    if(!status->sent_list.empty()) {
        return;
    }

    int buflen = bufleft(status);
    if(buflen < 0) buflen = 0;
    //创建回包
    auto pac = MakeIp(IPPROTO_TCP, &status->dst, &status->src);
    pac->tcp
        ->setseq(status->sent_seq - 1)
        ->setack(status->want_seq)
        ->setwindow(buflen >> status->send_wscale)
        ->setflag(TH_ACK);
    status->sent_ack = status->want_seq;
    status->flags |= TCP_KEEPALIVING;
    PendPkg(status, pac, nullptr, true);
}

// LISTEN or SYN-RECEIVED
void SynProc(std::shared_ptr<TcpStatus> status, std::shared_ptr<const Ip> pac, Buffer&&) {
    assert(status->state == TCP_LISTEN || status->state == TCP_SYN_RECV);
    uint32_t seq = pac->tcp->getseq();
    uint8_t flag = pac->tcp->getflag();

    if(flag & TH_RST) {
        clear_retrans_state(status);
        status->state = TCP_CLOSE;
        status->errCB(pac, TCP_RESET_ERR);
        return;
    }
    if((flag & TH_SYN) == 0 || (flag & TH_ACK) != 0) {
        LOGD(DVPN, "reply rst packets except syn\n");
        status->sent_seq = pac->tcp->getack();
        status->want_seq = seq;
        SendRst(status);
        status->errCB(pac, TCP_RESET_ERR);
        return;
    }
    if(status->state == TCP_SYN_RECV) {
        LOGD(DVPN, "drop dup syn packet\n");
        return;
    }
    status->state = TCP_SYN_RECV;
    status->src = pac->getsrc();
    status->dst = pac->getdst();
    status->sent_seq = tcp_now_ms();
    status->sent_ack = 0;
    status->recv_ack = status->sent_seq;
    status->want_seq = seq + 1;
    status->window = pac->tcp->getwindow();
    status->options = pac->tcp->getoptions();
    status->mss = std::max<uint16_t>(pac->tcp->getmss(), TCP_MIN_MSS);
    status->cwnd = std::min((uint32_t)status->mss * 4, (uint32_t)16384);
    if(status->options & (1ull << TCPOPT_TIMESTAMP)){
        uint32_t tsval = 0;
        uint32_t tsecr = 0;
        if(pac->tcp->gettimestamp(&tsval, &tsecr) == 1){
            status->ts_enable = 1;
            status->ts_recent = tsval;
        }else{
            status->options &= ~(1ull << TCPOPT_TIMESTAMP);
        }
    }
    if(status->options & (1ull << TCPOPT_WINDOW)){
        status->recv_wscale = std::min(pac->tcp->getwindowscale(), (uint8_t)14);
        status->send_wscale = TCP_WSCALE;
    }else{
        status->recv_wscale = 0;
        status->send_wscale = 0;
    }
    // 因为syn包中的wscale不生效，所以这里做下修正，为了bufleft不用特殊处理这种情况
    status->ssthresh = status->window;
    status->window >>= status->recv_wscale;
    status->reqCB(pac);
    if (isLocalIp(&status->src)) {
        status->flags |= TCP_LOCALIP;
    }
}

// SYN-RECEIVED --> ESTANBLISHED
void SendSyn(std::shared_ptr<TcpStatus> status) {
    assert(status->state == TCP_SYN_RECV);
    // tcp 创建回包 (syn + ack)
    auto pac = MakeIp(IPPROTO_TCP, &status->dst, &status->src);
    // rfc7323: The window field in a segment where the SYN bit is set (i.e., a <SYN>
    // or <SYN,ACK>) MUST NOT be scaled
    pac->tcp
        ->setseq(status->sent_seq++)
        ->setack(status->want_seq)
        ->setwindowscale(status->send_wscale)
        ->setwindow(bufleft(status))
        ->setmss(std::min(status->mss, (uint16_t)BUF_LEN))
        ->setflag(TH_ACK | TH_SYN);

    if (status->options & (1ull << TCPOPT_SACK_PERMITTED)) {
        pac->tcp->setsack(nullptr);
    }

    status->sent_ack = status->want_seq;
    status->state = TCP_ESTABLISHED;
    status->PkgProc = [status](auto&& v1, auto&& v2) {
        return DefaultProc(status, v1, std::forward<decltype(v2)>(v2));
    };

    PendPkg(status, pac, nullptr);
}

void UnReach(std::shared_ptr<TcpStatus> status, uint8_t code) {
    assert(status->state == TCP_SYN_RECV);
    Unreach(std::dynamic_pointer_cast<IpStatus>(status), code);
    clear_retrans_state(status);
    status->state = TCP_CLOSE;
}

static void update_rtt_sample(const std::shared_ptr<TcpStatus>& status, uint32_t minrtt) {
    if (minrtt == UINT32_MAX) {
        return;
    }
    if (status->srtt == 0) {
        status->srtt = minrtt;
        status->rttval = minrtt / 2;
    } else {
        uint64_t diff = status->srtt > minrtt ? (status->srtt - minrtt) : (minrtt - status->srtt);
        status->rttval = (uint32_t)((3ULL * status->rttval + diff) / 4);
        status->srtt = (uint32_t)((7ULL * status->srtt + minrtt) / 8);
    }
    uint64_t rto = (uint64_t)status->srtt + 4ULL * status->rttval;
    status->rto = (uint32_t)std::min<uint64_t>(std::max<uint64_t>(rto, RTO_MIN), RTO_MAX);
    LOGD(DVPN, "tcp rtt: %u, srtt: %u, rttval: %u, rto: %u[%u]\n",
         minrtt, status->srtt, status->rttval, status->rto, status->rto_factor);
}

// Handle ACK processing: Timestamp, SACK, duplicate ACK detection, RTT estimation, sent_list cleanup
// Returns false if connection was reset (caller should return immediately)
static bool handleAck(std::shared_ptr<TcpStatus> status, std::shared_ptr<const Ip> pac, size_t datalen) {
    uint32_t ack = pac->tcp->getack();
    uint8_t flag = pac->tcp->getflag();
    uint32_t tsval = 0;
    uint32_t tsecr = 0;
    bool has_timestamp = false;
    if (status->ts_enable) {
        has_timestamp = pac->tcp->gettimestamp(&tsval, &tsecr) == 1;
        // RFC 7323 §4.3：已通过 TH_RST 与 seq == want_seq 校验，按序更新 ts_recent
        if (has_timestamp && (status->ts_recent == 0 || after(tsval, status->ts_recent))) {
            status->ts_recent = tsval;
        }
    }

    if (after(ack, status->sent_seq)) {
        LOG("%s get ack from unsent seq (%u/%u), rst it\n", storage_ntoa(&status->src), ack, status->sent_seq);
        SendRst(status);
        status->errCB(pac, TCP_RESET_ERR);
        return false;
    }
    if (before(ack, status->recv_ack)) {
        LOG("%s get ack from old seq (%u/%u), ignore it\n", storage_ntoa(&status->src), ack, status->recv_ack);
        return true;
    }

    uint16_t pkt_win = pac->tcp->getwindow();
    bool win_changed = (pkt_win != status->window);
    status->window = pkt_win;

    SackPtr pkt_sack;
    SackSummary pkt_sinfo;
    if (status->options & (1ull << TCPOPT_SACK_PERMITTED)) {
        pac->tcp->getsack(pkt_sack);
        pkt_sinfo = sanitize_sack(pkt_sack, ack, status->sent_seq);
    }
    status->pull_job = updatejob_with_name(std::move(status->pull_job), [status_ = GetWeak(status), pac] {
        if (status_.expired()) {
            return;
        }
        auto status = status_.lock();
        status->ackCB(pac);
    }, "tcp_ack_cb", 0);

    bool is_keepalive_ack = (status->flags & TCP_KEEPALIVING) && (ack == status->recv_ack);
    if (ack == status->recv_ack && !is_keepalive_ack) {
        bool valid_base = !status->sent_list.empty()
                          && after(status->sent_seq, status->recv_ack)
                          && datalen == 0
                          && (flag & (TH_SYN | TH_FIN)) == 0;
        if (!valid_base) {
            return true;
        }
        if (pkt_sinfo.has_dsack && !pkt_sinfo.has_sack) {
            return true;
        }
        if (win_changed && !pkt_sinfo.has_sack) {
            return true;
        }
        SackSummary old_sinfo = sack_summary(status->sack.get());
        bool sack_advanced = (pkt_sinfo.bytes > old_sinfo.bytes)
                             || (pkt_sinfo.has_sack && (!old_sinfo.has_sack || after(pkt_sinfo.high, old_sinfo.high)));
        if (win_changed && !sack_advanced) {
            return true;
        }
        if (pkt_sinfo.has_sack) {
            status->sack = std::move(pkt_sack);
        }
        SackSummary sinfo = sack_summary(status->sack.get());
        uint32_t in_flight = status->sent_seq - status->recv_ack;
        if (!status->in_fast_recovery) {
            status->dupack++;
            if (status->dupack >= 3) {
                status->ssthresh = std::max(in_flight / 2, 2 * (uint32_t)status->mss);
                status->in_fast_recovery = true;
                status->recovery_seq = status->sent_seq;
                status->retrans_high = status->recv_ack;
                status->cwnd = sinfo.has_sack
                                   ? (status->ssthresh + sinfo.bytes)
                                   : (status->ssthresh + 3 * (uint32_t)status->mss);
                status->retrans_job = UpdateJob(std::move(status->retrans_job),
                                                [status_ = GetWeak(status)] { fast_retransmit(status_); }, 0);
            }
        } else {
            if (sinfo.has_sack) {
                status->cwnd = status->ssthresh + sinfo.bytes;
                if (sack_advanced) {
                    status->retrans_job = UpdateJob(std::move(status->retrans_job),
                                                    [status_ = GetWeak(status)] { fast_retransmit(status_); }, 0);
                }
            } else {
                status->cwnd = std::min(status->cwnd + (uint32_t)status->mss, status->ssthresh + in_flight);
            }
        }
        return true;
    }

    status->sack = std::move(pkt_sack);
    uint32_t acked = ack - status->recv_ack;
    status->flags &= ~TCP_KEEPALIVING;
    status->rto_factor = 1;
    status->dupack = 0;
    status->recv_ack = ack;

    if (acked > 0) {
        if (status->in_fast_recovery) {
            if (nobefore(ack, status->recovery_seq)) {
                status->cwnd = status->ssthresh;
                status->in_fast_recovery = false;
                status->retrans_high = 0;
                status->sack.reset();
                status->retrans_job.reset(nullptr);
            } else {
                if (pkt_sinfo.has_sack) {
                    status->cwnd = status->ssthresh + pkt_sinfo.bytes;
                } else {
                    if (acked >= status->cwnd) {
                        status->cwnd = status->mss;
                    } else {
                        status->cwnd -= acked;
                        if (acked >= status->mss) {
                            status->cwnd += status->mss;
                        }
                    }
                    status->cwnd = std::max(status->cwnd, (uint32_t)status->mss);
                }
                status->retrans_job = UpdateJob(std::move(status->retrans_job),
                                                [status_ = GetWeak(status)] { fast_retransmit(status_); }, 0);
            }
        } else {
            if (status->cwnd < status->ssthresh) {
                status->cwnd = std::min(status->cwnd + std::min((uint32_t)status->mss, acked), TCP_MAX_CWND);
            } else if (status->cwnd > 0) {
                uint32_t inc = std::max((uint32_t)((uint64_t)status->mss * status->mss / status->cwnd), 1u);
                status->cwnd = std::min(status->cwnd + inc, TCP_MAX_CWND);
            }
        }
    }
    if (status->state == TCP_FIN_WAIT1 && ack == status->sent_seq) {
        status->state = TCP_FIN_WAIT2;
    }

    uint32_t minrtt = UINT32_MAX;
    uint32_t now = tcp_now_ms();
    // KeepAlive 应答回显空闲前旧 TSecr（RFC 7323 §4.3），不得用于 RTT 采样
    if (!is_keepalive_ack && has_timestamp && tsecr != 0 && noafter(tsecr, now) && (now - tsecr) <= 2 * RTO_MAX) {
        minrtt = std::max(now - tsecr, 1u);
    }
    bool saw_retrans = false;
    while (!status->sent_list.empty()) {
        auto& front = status->sent_list.front();
        uint32_t start_seq = front.pac->tcp->getseq();
        uint32_t end_seq = start_seq + front.bb.len;
        uint8_t flags = front.pac->tcp->getflag();
        if (flags & (TH_SYN | TH_FIN)) {
            end_seq++;
        }
        if (front.retransmitted) {
            saw_retrans = true;
        }
        if (!is_keepalive_ack && !has_timestamp && !saw_retrans && before(start_seq, ack)) {
            uint32_t raw_rtt = now - front.first_sent;
            if (raw_rtt <= 2 * RTO_MAX) {
                minrtt = std::min(minrtt, std::max(raw_rtt, 1u));
            }
        }
        if (noafter(end_seq, ack)) {
            status->sent_list.pop_front();
        } else {
            break;
        }
    }
    if (!is_keepalive_ack) {
        update_rtt_sample(status, minrtt);
    }
    if (status->sent_list.empty()) {
        status->rto_job.reset(nullptr);
        status->retrans_job.reset(nullptr);
    } else {
        status->rto_job = UpdateJob(std::move(status->rto_job),
                                    [status_ = GetWeak(status)] { rto_timeout(status_); },
                                    current_rto_ms(status));
    }
    return true;
}

// Handle received data consumption, window update, and FIN state transitions
static void handleRecvData(std::shared_ptr<TcpStatus> status, std::shared_ptr<const Ip> pac,
                           Buffer&& bb, uint8_t flag, size_t datalen) {
    if(datalen > status->rbuf.cap()) {
        LOG("%s get pkt oversize of window (%zu/%zu), rst it\n",
            storage_ntoa(&status->src), datalen, status->rbuf.cap());
        SendRst(status);
        status->errCB(pac, TCP_RESET_ERR);
        return;
    }
    status->rx_packets++;
    if(datalen > 0) {
        //处理数据
        bb.reserve(pac->gethdrlen());
        status->rbuf.put(std::move(bb));
        status->want_seq += datalen;
        status->rx_bytes += datalen;
        status->ack_job = UpdateJob(std::move(status->ack_job),
                                    [status_ = GetWeak(status)] {SendAck(status_);}, 0);
    }
    if(flag & TH_FIN){ //fin包，回ack包
        status->want_seq++;
        status->flags |= TCP_FIN_RECVD;
        switch(status->state){
        case TCP_CLOSE_WAIT:
            LOG("%s get dup fin, send rst back\n", storage_ntoa(&status->src));
            SendRst(status);
            status->errCB(pac, TCP_RESET_ERR);
            return;
        case TCP_ESTABLISHED:
            status->state = TCP_CLOSE_WAIT;
            break;
        case TCP_FIN_WAIT1:
            status->state = TCP_CLOSING;
            status->PkgProc = [status](auto&& v1, auto&& v2) {
                return CloseProc(status, v1, std::forward<decltype(v2)>(v2));
            };
            break;
        case TCP_FIN_WAIT2:
            status->state = TCP_TIME_WAIT;
            status->PkgProc = [status](auto&& v1, auto&& v2) {
                return CloseProc(status, v1, std::forward<decltype(v2)>(v2));
            };
            break;
        }
        status->ack_job = UpdateJob(std::move(status->ack_job),
                                    [status_ = GetWeak(status)]{SendAck(status_);}, 0);
    }
}

// ESTABLISHED or CLOSE-WAIT or FIN-WAIT1 or FIN-WAIT2
// 只有这个函数会从对端接收数据(data)
void DefaultProc(std::shared_ptr<TcpStatus> status, std::shared_ptr<const Ip> pac, Buffer&& bb) {
    assert(status->state == TCP_ESTABLISHED ||
           status->state == TCP_CLOSE_WAIT ||
           status->state == TCP_FIN_WAIT1 ||
           status->state == TCP_FIN_WAIT2);
    uint32_t seq = pac->tcp->getseq();
    uint8_t flag = pac->tcp->getflag();

    if(flag & TH_RST){//rst包，不用回包，直接断开
        LOGE("<tcp> %s -> %s got rst.\n",
             std::string(storage_ntoa(&status->src)).c_str(), std::string(storage_ntoa(&status->dst)).c_str());
        clear_retrans_state(status);
        status->state = TCP_CLOSE;
        status->errCB(pac, TCP_RESET_ERR);
        return;
    }

    if((status->flags & TCP_LOCALIP) == 0) {
        //推迟发送 keepalive 包
        status->keepalive_job = UpdateJob(std::move(status->keepalive_job),
                                          [status_ = GetWeak(status)] { KeepAlive(status_); }, 60000);
    }

    if(seq != status->want_seq){
        //判断是否是重传的syn报文
        if ((flag & TH_SYN) && (flag & TH_ACK) == 0) {
            bool syn_pending = !status->sent_list.empty()
                               && (status->sent_list.front().pac->tcp->getflag() & TH_SYN);
            if (syn_pending) {
                if (seq != status->want_seq - 1) {
                    //序列号不对，回复rst
                    LOGD(DVPN, "%s get syn packet with wrong seq(%u/%u), reply rst.\n", storage_ntoa(&status->src), seq, status->want_seq);
                    SendRst(status);
                    status->errCB(pac, TCP_RESET_ERR);
                } else {
                    LOGD(DVPN, "%s get dup syn packet, reply synack(%u/%u).\n", storage_ntoa(&status->src), seq, status->want_seq);
                    pkgLogger logger("resent");
                    resend_ctrl_pkt(status, status->sent_list.front(), logger);
                }
                return;
            }
            // 握手早已完成时收到迟到/伪造 SYN：按 RFC 5961 回复 Challenge ACK
            status->flags |= TCP_ACK_ONLY;
            status->sent_ack = status->want_seq - 1;
            status->ack_job = UpdateJob(std::move(status->ack_job),
                                        [status_ = GetWeak(status)] { SendAck(status_); }, 0);
            return;
        }
        if(seq == status->want_seq - 1) {
            LOGD(DVPN, "%s get keep-alive pkt, reply ack(%u/%u).\n", storage_ntoa(&status->src), seq, status->want_seq);
        }else {
            LOG("%s get unwanted pkt, reply ack(%u/%u).\n", storage_ntoa(&status->src), seq, status->want_seq);
            status->flags |= TCP_ACK_ONLY;
        }
        status->sent_ack = status->want_seq - 1; //to force send tcp ack
        status->ack_job = UpdateJob(std::move(status->ack_job),
                                    [status_ = GetWeak(status)] {SendAck(status_);}, 0);
        return;
    }

    size_t datalen = bb.len > pac->gethdrlen() ? bb.len - pac->gethdrlen() : 0;
    if((flag & TH_ACK) && !handleAck(status, pac, datalen)) {
        return;
    }

    handleRecvData(status, pac, std::move(bb), flag, datalen);
}

void SendAck(std::weak_ptr<TcpStatus> status_) {
    if(status_.expired()){
        return;
    }
    auto status = status_.lock();
    assert(noafter(status->sent_ack, status->want_seq));

    if(status->flags & TCP_FIN_DELIVERED) {
        assert(status->rbuf.length() == 0);
    }else{
        auto pac = MakeIp(IPPROTO_TCP, &status->src, &status->dst);
        if(status->rbuf.length() > 0) {
            if(status->flags & TCP_ACK_ONLY) {
                status->ack_job = UpdateJob(std::move(status->ack_job),
                                            [status_ = GetWeak(status)] {SendAck(status_);}, 0);
            } else {
                auto bb = status->rbuf.get();
                size_t len = status->dataCB(pac, std::move(bb));
                status->rbuf.consume(len);
            }
        }
        if((status->flags & TCP_FIN_RECVD) && status->rbuf.length() == 0){
            status->dataCB(pac, nullptr);
            status->flags |= TCP_FIN_DELIVERED;
        }
    }

    status->flags &= ~TCP_ACK_ONLY;
    // 下面两个条件不能提前判断，不然会导致rbuf不能及时消费
    if(status->state == TCP_CLOSE) {
        status->ack_job.reset(nullptr);
        return;
    }
    if(status->sent_ack == status->want_seq){
        return;
    }
    int buflen = bufleft(status);
    if(buflen < 0) buflen = 0;
    //创建回包
    auto pac = MakeIp(IPPROTO_TCP, &status->dst, &status->src);
    pac->tcp
        ->setseq(status->sent_seq)
        ->setack(status->want_seq)
        ->setwindow(buflen >> status->send_wscale)
        ->setflag(TH_ACK);

    status->sent_ack = status->want_seq;
    PendPkg(status, pac, nullptr);
    if(status->state == TCP_TIME_WAIT){
        clear_retrans_state(status);
        status->state = TCP_CLOSE;
        status->errCB(MakeIp(IPPROTO_TCP, &status->src, &status->dst), NOERROR);
    }
}

void SendData(std::shared_ptr<TcpStatus> status, Buffer&& bb) {
    if(status->flags & TCP_KEEPALIVING) {
        for (auto it = status->sent_list.begin(); it != status->sent_list.end(); ) {
            uint8_t f = it->pac->tcp->getflag();
            if (it->bb.len == 0 && (f & (TH_SYN | TH_FIN)) == 0) {
                it = status->sent_list.erase(it);
            } else {
                ++it;
            }
        }
        if (status->sent_list.empty()) {
            status->rto_job.reset(nullptr);
        }
        status->rto_factor = 1;
        status->flags &= ~TCP_KEEPALIVING;
    }
    assert(status->state == TCP_ESTABLISHED || status->state == TCP_CLOSE_WAIT);
    if (bb.len == 0) {
        auto pac = MakeIp(IPPROTO_TCP, &status->dst, &status->src);
        pac->tcp
            ->setseq(status->sent_seq++)
            ->setack(status->want_seq)
            ->setwindow(bufleft(status) >> status->send_wscale)
            ->setflag(TH_FIN | TH_ACK);

        //LOGD(DVPN, "%s (%u - %u)\n", key.getString("<-"), sent_seq-1, want_seq);
        status->sent_ack = status->want_seq;
        PendPkg(status, pac, nullptr);
        switch (status->state) {
        case TCP_ESTABLISHED:
            status->state = TCP_FIN_WAIT1;
            break;
        case TCP_CLOSE_WAIT:
            status->state = TCP_LAST_ACK;
            status->PkgProc = [status](auto&& v1, auto&& v2) {
                return CloseProc(status, v1, std::forward<decltype(v2)>(v2));
            };
            break;
        }
        return;
    }
    if((int)bb.len > Cap(status)){
        LOGE("%s send pkt will oversize of window (%zu/%d)\n",
             storage_ntoa(&status->src), bb.len, (int)Cap(status));
    }
    //LOGD(DVPN, "%s (%u - %u) size: %zu\n", key.getString("<-"), sent_seq, want_seq, bb.len);
    auto pac = MakeIp(IPPROTO_TCP, &status->dst, &status->src);
    pac->tcp
        ->setseq(status->sent_seq)
        ->setack(status->want_seq)
        ->setwindow(bufleft(status) >> status->send_wscale)
        ->setflag(TH_ACK | TH_PUSH);

    status->sent_seq += bb.len;
    status->sent_ack = status->want_seq;
    PendPkg(status, pac, std::move(bb));
}

void SendRst(std::shared_ptr<TcpStatus> status) {
    clear_retrans_state(status);
    status->state = TCP_CLOSE;
    auto pac = MakeIp(IPPROTO_TCP, &status->dst, &status->src);
    pac->tcp
        ->setseq(status->sent_seq)
        ->setack(status->want_seq)
        ->setwindow(0)
        ->setflag(TH_RST | TH_ACK);

    PendPkg(status, pac, nullptr);
}

// LAST_ACK or CLOSING
void CloseProc(std::shared_ptr<TcpStatus> status, std::shared_ptr<const Ip> pac, Buffer&& bb) {
    assert(status->state == TCP_LAST_ACK || status->state == TCP_CLOSING || status->state == TCP_TIME_WAIT);
    uint32_t ack = pac->tcp->getack();
    uint32_t seq = pac->tcp->getseq();
    uint8_t flag = pac->tcp->getflag();

    if(flag & TH_RST) {
        clear_retrans_state(status);
        status->state = TCP_CLOSE;
        status->errCB(pac, TCP_RESET_ERR);
        return;
    }
    if(seq != status->want_seq){
        status->sent_ack = status->want_seq - 1; //to force send tcp ack
        status->flags |= TCP_ACK_ONLY;
        return SendAck(status);
    }

    if(flag & TH_ACK){
        size_t datalen = bb.len > pac->gethdrlen() ? bb.len - pac->gethdrlen() : 0;
        if (!handleAck(status, pac, datalen)) {
            return;
        }
        if(ack == status->sent_seq) {
            clear_retrans_state(status);
            status->state = TCP_CLOSE;
            status->errCB(pac, NOERROR);
            return;
        }
    } else {
        SendRst(status);
        status->errCB(pac, NOERROR);
        return;
    }
}

NetStat TcpStatus::getNetStat() const {
    return {(uint64_t)srtt * 1000, tx_packets, rx_packets, retransmits};
}
