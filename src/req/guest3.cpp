//
// Created by choury on 2022/3/19.
//

#include "guest3.h"
#include "guest_sni.h"
#include "res/responser.h"
#include "res/rproxy3.h"
#include "prot/quic/quicio.h"
#include "prot/memio.h"
#include "hook/hook.h"
#include <assert.h>
#include <inttypes.h>

void Guest3::init() {
    cb = IQuicCallback::create()->onRead([this](Buffer&& bb) -> size_t {
        HOOK_BPF(this, statusmap, bb);
        LOGD(DHTTP3, "<guest3> (%s) read [%" PRIu64"]: len:%zu\n", dumpAddr(this->rwer->getSrc()).c_str(), bb.id, bb.len);
        if(bb.len == 0){
            //fin
            if(ctrlid_remote && bb.id == ctrlid_remote){
                Error(PROTOCOL_ERR, HTTP3_ERR_CLOSED_CRITICAL_STREAM);
                return 0;
            }
            if(!statusmap.count(bb.id)){
                return 0;
            }
            LOGD(DHTTP3, "<guest3> [%" PRIu64 "]: end of stream\n", bb.id);
            ReqStatus& status = statusmap[bb.id];
            if(status.expect_len >= 0 && status.recv_len != (uint64_t)status.expect_len){
                //RFC 9114 §4.1.2:FIN时流内数据总长不等于content-length即malformed，流错误
                LOGE("[%" PRIu64 "]: <guest3> body less than content-length: %" PRIu64 "/%" PRId64 "\n",
                     status.req->request_id, status.recv_len, status.expect_len);
                status.cleanJob = AddJob(([this, id = bb.id]{Clean(id, HTTP3_ERR_MESSAGE_ERROR);}), 0, 0);
                return 0;
            }
            status.rw->push_data(Buffer{nullptr, bb.id});
            status.flags |= HTTP_REQ_COMPLETED;
            if(status.flags & HTTP_RES_COMPLETED) {
                status.cleanJob = AddJob(([this, id = bb.id]{Clean(id, NOERROR);}), 0, 0);
            }
            return 0;
        }

        size_t ret = 0;
        size_t len = 0;
        while((bb.len > 0) && (ret = Http3_Proc(bb))){
            len += ret;
        }
        return len;
    })->onWrite([this](uint64_t id){
        if(id == 0){
            for(auto& i : statusmap){
                if(i.second.flags & (HTTP_RES_COMPLETED | HTTP_CLOSED_F | HTTP_RST)){
                    continue;
                }
                if(this->rwer->cap(i.first) > HTTP3_DATA_HEADER_MAX){
                    i.second.rw->pull(i.first);
                }
            }
            return;
        }
        if(statusmap.count(id) == 0){
            LOGD(DHTTP3, "<guest3> pull unknown stream: %" PRIu64 "\n", id);
            return;
        }
        ReqStatus& status = statusmap[id];
        if(status.flags & (HTTP_RES_COMPLETED | HTTP_CLOSED_F | HTTP_RST)){
            return;
        }
        if(this->rwer->cap(id) > HTTP3_DATA_HEADER_MAX){
            status.rw->pull(id);
        }
    })->onError([this](int ret, int code){
        Error(ret, code);
    });
    std::dynamic_pointer_cast<IQuicCallback>(cb)->onDatagram([this](Buffer&& bb){
        LOGD(DHTTP3, "<guest3> (%s) read datagram, len:%zu\n", dumpAddr(this->rwer->getSrc()).c_str(), bb.len);
        Datagram_Proc(std::move(bb));
    })->onReset([this](uint64_t id, uint32_t error){
        RstProc(id, error);
    })->onConnect([this](const sockaddr_storage&, uint32_t){
        connected();
    });
    rwer->SetCallback(cb);
}

void Guest3::connected() {
    std::shared_ptr<QuicBase> qrwer = std::dynamic_pointer_cast<QuicBase>(rwer);
    const unsigned char *data;
    unsigned int len;
    qrwer->getAlpn(&data, &len);
    if(data == nullptr || data[0] == 0) {
        LOGE("(%s) no protocol found\n", dumpAddr(rwer->getSrc()).c_str());
        return Server::deleteLater(PROTOCOL_ERR);
    }
    if (len == 2 && strncasecmp((const char*)data, "h3", 2) == 0) {
        Init();
        return;
    }
    if (len == 2 && strncasecmp((const char*)data, "r3", 2) == 0) {
        (new Rproxy3(rwer))->init();
        rwer = nullptr;
        return Server::deleteLater(NOERROR);
    }
    LOGE("(%s) unknown protocol: %.*s\n", dumpAddr(rwer->getSrc()).c_str(), len, data);
    return Server::deleteLater(PROTOCOL_ERR);
}

Guest3::Guest3(std::shared_ptr<QuicRWer> rwer): Requester(rwer) {
    init();
}

Guest3::Guest3(std::shared_ptr<QuicMer> rwer): Requester(rwer) {
    init();
    mitmProxy = true;
}

Guest3::~Guest3() {
}

void Guest3::AddInitData(Buffer&& buff) {
    auto qrwer = std::dynamic_pointer_cast<QuicBase>(rwer);
    qrwer->walkPackets(std::move(buff));
}

void Guest3::Error(int ret, int code){
    LOGE("(%s): <guest3> error: %d/%d\n", dumpAddr(rwer->getSrc()).c_str(), ret, code);
    deleteLater(ret);
}

size_t Guest3::RecvStream(Buffer&& bb){
    ReqStatus& status = statusmap.at(bb.id);
    assert((status.flags & HTTP_RES_COMPLETED) == 0);
    if(bb.len == 0){
        LOGD(DHTTP3, "<guest3> %" PRIu64" recv data [%" PRIu64"]: EOF\n",
             status.req->request_id, bb.id);
        SendData({nullptr, bb.id});
        status.flags |= HTTP_RES_COMPLETED;
        if(status.flags & HTTP_REQ_COMPLETED) {
            status.cleanJob = AddJob(([this, id = bb.id]{Clean(id, NOERROR);}), 0, 0);
        }
        return 0;
    }
    auto len = bb.len;
    if(status.req->ismethod("HEAD")){
        LOGD(DHTTP3, "<guest3> %" PRIu64" recv data [%" PRIu64"]: HEAD req discard body\n",
                status.req->request_id, bb.id);
        return len;
    }
    ssize_t cap = rwer->cap(bb.id) - HTTP3_DATA_HEADER_MAX;
    if(cap <= 0) {
        LOGD(DHTTP3, "[%" PRIu64 "]: <guest3> (%" PRIu64 ") the quic write window is full (%s)\n",
             status.req->request_id, bb.id, status.req->geturl().c_str());
        return 0;
    }
    len = std::min(len, (size_t)cap);
    bb.truncate(len);
    LOGD(DHTTP3, "<guest3> %" PRIu64 " recv data [%" PRIu64"]: %zu, cap: %zd\n",
            status.req->request_id, bb.id, bb.len, cap);
    PushData(std::move(bb));
    return len;
}

size_t Guest3::RecvPacket(Buffer&& bb){
    ReqStatus& status = statusmap.at(bb.id);
    assert((status.flags & HTTP_RES_COMPLETED) == 0);
    if(bb.len == 0){
        LOGD(DHTTP3, "<guest3> %" PRIu64" recv packet [%" PRIu64"]: EOF\n",
             status.req->request_id, bb.id);
        SendData({nullptr, bb.id});
        status.flags |= HTTP_RES_COMPLETED;
        if(status.flags & HTTP_REQ_COMPLETED) {
            status.cleanJob = AddJob(([this, id = bb.id]{Clean(id, NOERROR);}), 0, 0);
        }
        return 0;
    }
    auto len = bb.len;
    if(http3_flag & HTTP3_FLAG_H3_DATAGRAM){
        LOGD(DHTTP3, "<guest3> %" PRIu64 " recv datagram [%" PRIu64"]: %zu\n",
             status.req->request_id, bb.id, bb.len);
        PushDatagram(std::move(bb));
        return len;
    }
    ssize_t cap = rwer->cap(bb.id) - HTTP3_DATA_HEADER_MAX;
    if(cap < (ssize_t)len) {
        LOGD(DHTTP3, "[%" PRIu64 "]: <guest3> (%" PRIu64 ") the quic write window is full (%s)\n",
             status.req->request_id, bb.id, status.req->geturl().c_str());
        return 0;
    }
    LOGD(DHTTP3, "<guest3> %" PRIu64 " recv packet [%" PRIu64"]: %zu, cap: %zd\n",
            status.req->request_id, bb.id, bb.len, cap);
    PushData(std::move(bb));
    return len;
}

void Guest3::ReqProc(uint64_t id, std::shared_ptr<HttpReqHeader> header) {
    LOGD(DHTTP3, "<guest3> %" PRIu64 " (%s) ReqProc %s\n",
         header->request_id, dumpAddr(rwer->getSrc()).c_str(), header->geturl().c_str());
    if(statusmap.count(id)){
        LOGD(DHTTP3, "<guest3> ReqProc dup id: %" PRIu64"\n", id);
        Reset(id, HTTP3_ERR_STREAM_CREATION_ERROR);
        return;
    }
    if(statusmap.size() >= MAX_CONCURRENT_REQS) {
        LOGE("(%s): <guest3> too many request streams: %zd, refuse stream %" PRIu64"\n",
             dumpAddr(rwer->getSrc()).c_str(), statusmap.size(), id);
        Reset(id, HTTP3_ERR_REQUEST_REJECTED);
        return;
    }
    if (mitmProxy) {
        strcpy(header->Dest.protocol, "quic");
    }

    auto _cb = response(id);
    std::shared_ptr<MemRWer> rw;
    if(strcmp(header->Dest.protocol, "udp") == 0 || strcmp(header->Dest.protocol, "icmp") == 0) {
        _cb->onData([this, id](Buffer&& bb) -> size_t {
            bb.id = id;
            return RecvPacket(std::move(bb));
        });
        rw = std::make_shared<PMemRWer>(getSrc(), getDst(), _cb);
    } else {
        rw = std::make_shared<MemRWer>(getSrc(), getDst(), _cb);
    }
    statusmap[id] = ReqStatus{
        header,
        rw,
        _cb,
    };
    ReqStatus& status = statusmap[id];
    if(should_sniff_sni(header, this)) {
        //先发200再置REPLIED标志，顺序反了200会被守卫吞掉
        auto res = UnpackHttpRes("HTTP/1.1 200 Connection established" CRLF CRLF);
        res->request_id = id;
        rw->SendHeader(res);
        status.flags = HTTP_REPLIED_F;
        new Guest_sni(status.rw, header);
        return;
    }
    if(!header->ismethod("CONNECT") && strcmp(header->Dest.protocol, "websocket") != 0){
        if(const char* cl = header->get("Content-Length")){
            //RFC 9114 §4.1.2:content-length必须等于流内数据总长，入口处记录，Data/fin强制
            status.expect_len = strtoull(cl, nullptr, 10);
        }
    }
    distribute(status.req, status.rw);
}

ssize_t Guest3::DataProc(Buffer& bb) {
    HOOK_BPF(this, statusmap, bb);
    if(statusmap.count(bb.id)){
        ReqStatus& status = statusmap[bb.id];
        if(status.flags & HTTP_REQ_COMPLETED){
            LOGD(DHTTP3, "<guest3> DataProc after closed, id: %" PRIu64"\n", bb.id);
            status.cleanJob = AddJob(([this, id = bb.id]{Clean(id, HTTP3_ERR_STREAM_CREATION_ERROR);}), 0, 0);
            size_t len = bb.len;
            bb.len = 0;
            return (ssize_t)len;
        }
        size_t cap = status.rw->bufsize();
        if(cap == 0){
            LOGD(DHTTP3, "[%" PRIu64 "]: <guest3> (%" PRIu64") the host's buff is full (%s)\n",
                 status.req->request_id, bb.id, status.req->geturl().c_str());
            return -1;
        }
        size_t to_push = std::min(bb.len, cap);
        if(status.expect_len >= 0 && status.recv_len + to_push > (uint64_t)status.expect_len){
            //RFC 9114 §4.1.2:流内数据总长超出content-length即malformed，超发字节绝不转发(防走私)
            LOGE("[%" PRIu64 "]: <guest3> body exceeds content-length: %" PRIu64 " + %zu > %" PRId64 "\n",
                 status.req->request_id, status.recv_len, to_push, status.expect_len);
            status.cleanJob = AddJob(([this, id = bb.id]{Clean(id, HTTP3_ERR_MESSAGE_ERROR);}), 0, 0);
            size_t len = bb.len;
            bb.len = 0;
            return (ssize_t)len;
        }
        status.recv_len += to_push;
        if(to_push < bb.len){
            Buffer cbb = bb;
            cbb.truncate(to_push);
            status.rw->push_data(std::move(cbb));
            bb.reserve((int)to_push);
            return (ssize_t)to_push;
        }
        size_t len = bb.len;
        status.rw->push_data(std::move(bb));
        bb.len = 0;
        return (ssize_t)len;
    }else{
        LOGD(DHTTP3, "<guest3> DataProc not found id: %" PRIu64"\n", bb.id);
        Reset(bb.id, HTTP3_ERR_STREAM_CREATION_ERROR);
        size_t len = bb.len;
        bb.len = 0;
        return (ssize_t)len;
    }
}

void Guest3::DatagramProc(Buffer&& bb) {
    // Check if stream exists
    if(statusmap.count(bb.id) == 0) {
        LOGD(DHTTP3, "<guest3> Datagram for non-existent stream %" PRIu64", dropping\n", bb.id);
        return;
    }

    ReqStatus& status = statusmap[bb.id];
    if(status.flags & (HTTP_RST | HTTP_CLOSED_F)) {
        LOGD(DHTTP3, "<guest3> DategramProc after closed, id: %" PRIu64"\n", bb.id);
        return;
    }

    // Forward datagram to the response handler
    status.rw->push_data(std::move(bb));
}

std::shared_ptr<IMemRWerCallback> Guest3::response(uint64_t id) {
    return IMemRWerCallback::create()->onHeader([this, id](std::shared_ptr<HttpResHeader> res){
        ReqStatus &status = statusmap.at(id);
        if((status.flags & HTTP_REPLIED_F) && status.req->ismethod("CONNECT")) {
            //200已先行应答，吞掉上游响应头不重复发送
            if(memcmp(res->status, "200", 3) == 0){
                rwer->Unblock(id);
                return;
            }
            status.cleanJob = AddJob(([this, id]{Clean(id, HTTP3_ERR_INTERNAL_ERROR);}), 0, 0);
            return;
        }
        LOGD(DHTTP3, "<guest3> get response [%" PRIu64"]: %s\n", id, res->status);
        HttpLog(dumpAddr(rwer->getSrc()), status.req, res);
        if(mitmProxy) {
            res->del("Strict-Transport-Security");
        }

        Block buff(BUF_LEN);
        size_t len = qpack_encoder.PackHttp3Res(res, buff.data(), BUF_LEN);
        if(len == 0){
            LOGE("http3 response header too long: %" PRIu64 "\n", res->request_id);
            deleteLater(PROTOCOL_ERR);
            return;
        }
        size_t pre = variable_encode_len(HTTP3_STREAM_HEADERS) + variable_encode_len(len);
        char *p = (char *) buff.reserve(-pre);
        QuicCursor c(p, pre);
        c.variable_encode(HTTP3_STREAM_HEADERS);
        c.variable_encode(len);
        SendData({std::move(buff), len + pre, id});
    })->onData([this, id](Buffer&& bb) -> size_t {
        bb.id = id;
        return RecvStream(std::move(bb));
    })->onWrite([this, id](uint64_t){
        rwer->Unblock(id);
    })->onSignal([this, id](Signal s) {
        ReqStatus& status = statusmap.at(id);
        LOGD(DHTTP3, "<guest3> signal [%d] %" PRIu64 ": %d\n",
            (int)id, status.req->request_id, (int)s);
        switch(s){
        case CHANNEL_ABORT:
            status.flags |= HTTP_CLOSED_F;
            status.cleanJob = AddJob(([this, id]{Clean(id, HTTP3_ERR_INTERNAL_ERROR);}), 0, 0);
            return;
        }
    })->onCap([this, id]() -> ssize_t {
        return rwer->cap(id) - HTTP3_DATA_HEADER_MAX;
    });
}

void Guest3::Clean(uint64_t id, uint32_t errcode) {
    if(statusmap.count(id) == 0){
        return;
    }
    data_remain.erase(id);

    ReqStatus& status = statusmap[id];
    if((status.flags & HTTP_RST) == 0 && ((status.flags&HTTP_REQ_COMPLETED) == 0 || (status.flags&HTTP_RES_COMPLETED) == 0)){
        Reset(id, errcode);
    }
    status.cb = nullptr;
    if((status.flags & HTTP_CLOSED_F) == 0){
        status.rw->push_signal(CHANNEL_ABORT);
    }
    statusmap.erase(id);
}

void Guest3::RstProc(uint64_t id, uint32_t errcode) {
    if(statusmap.count(id)){
        ReqStatus& status = statusmap[id];
        if(errcode){
            LOGE("[%" PRIu64 "]: <guest3> (%" PRIu64"): stream reset:%d flags:0x%x\n",
                 status.req->request_id, id, errcode, status.flags);
        }
        status.flags |= HTTP_RST;
        Clean(id, errcode);
    } else {
        LOGD(DHTTP3, "reset for no exist id: %" PRIu64"\n", id);
    }
}

void Guest3::GoawayProc(uint64_t id) {
    LOGD(DHTTP3, "<guest3> [%" PRIu64 "]: goaway\n", id);
    return deleteLater(NOERROR);
}

void Guest3::SendData(Buffer&& bb) {
    rwer->Send(std::move(bb));
}

void Guest3::SendDatagram(Buffer&& bb) {
    std::dynamic_pointer_cast<QuicBase>(rwer)->sendDatagram(std::move(bb));
}

uint64_t Guest3::CreateUbiStream() {
    return std::dynamic_pointer_cast<QuicBase>(rwer)->createUbiStream();
}

uint64_t Guest3::CreateBiStream() {
    return std::dynamic_pointer_cast<QuicBase>(rwer)->createBiStream();
}

void Guest3::Reset(uint64_t id, uint32_t code) {
    return std::dynamic_pointer_cast<QuicBase>(rwer)->reset(id, code);
}

void Guest3::ErrProc(int errcode) {
    LOGE("(%s): Guest3 http3 error:0x%08x\n", dumpAddr(rwer->getSrc()).c_str(), errcode);
    http3_flag |= HTTP3_FLAG_ERROR;
    deleteLater(errcode);
}

void Guest3::deleteLater(uint32_t errcode){
    http3_flag |= HTTP3_FLAG_CLEANNING;
    if((http3_flag & HTTP3_FLAG_GOAWAYED) == 0){
        Goaway(maxDataId);
    }
    for(auto& i: statusmap){
        if((i.second.flags & HTTP_CLOSED_F) == 0) {
            i.second.rw->push_signal(CHANNEL_ABORT);
        }
        i.second.flags |= HTTP_CLOSED_F;
    }
    std::dynamic_pointer_cast<QuicBase>(rwer)->close(errcode);
    return Server::deleteLater(errcode);
}


void Guest3::dump_stat(Dumper dp, void* param) {
    dp(param, "Guest3 %p, data id: %" PRIx64"\n"
            "local ctr:%" PRIx64", remote ctr:%" PRIx64", "
            "local eqpack:%" PRIx64", remote eqpack:%" PRIx64", local dqpack:%" PRIx64", remote dqpack:%" PRIx64"\n",
            this, maxDataId, ctrlid_local, ctrlid_remote,
            qpackeid_local, qpackeid_remote, qpackdid_local, qpackdid_remote);
    for(auto& i: statusmap){
        dp(param, "  0x%lx [%" PRIu64 "]: %s %s, time: %dms, flags: 0x%08x [%s]\n",
           i.first, i.second.req->request_id,
           i.second.req->method,
           i.second.req->geturl().c_str(),
           getmtime() - std::get<1>(i.second.req->tracker[0]),
           i.second.flags,
           i.second.req->get("User-Agent"));
    }
    rwer->dump_status(dp, param);
}

void Guest3::dump_usage(Dumper dp, void *param) {
    size_t req_usage  = 0;
    for(const auto& i: statusmap) {
        req_usage += sizeof(i.first) + sizeof(i.second);
        req_usage += i.second.req->mem_usage();
    }
    dp(param, "Guest3 %p: %zd, reqmap: %zd, rwer: %zd\n",
       this, sizeof(*this) + qpack_encoder.get_dynamic_table_size() + qpack_decoder.get_dynamic_table_size(),
       req_usage, rwer->mem_usage());
}
