#include "proxy3.h"
#include "hook/hook.h"
#include "prot/quic/quicio.h"

#include <assert.h>
#include <inttypes.h>


Proxy3::Proxy3(std::shared_ptr<RWer> rwer){
    this->rwer = rwer;
    cb = IQuicCallback::create()->onRead([this](Buffer&& bb) -> size_t {
        HOOK_BPF(this, statusmap, bb);
        LOGD(DHTTP3, "<proxy3> (%s) read [%" PRIu64"]: len:%zu\n", dumpAddr(this->rwer->getSrc()).c_str(), bb.id, bb.len);
        if(bb.len == 0){
            //fin
            if(ctrlid_remote && bb.id == ctrlid_remote){
                Error(PROTOCOL_ERR, HTTP3_ERR_CLOSED_CRITICAL_STREAM);
                return 0;
            }
            if(!statusmap.count(bb.id)){
                return 0;
            }
            ReqStatus& status = statusmap[bb.id];
            LOGD(DHTTP3, "<proxy3> [%" PRIu64 "]: end of stream\n", bb.id);
            assert((status.flags & HTTP_RES_COMPLETED) == 0);
            status.flags |= HTTP_RES_COMPLETED;
            status.rw->Send(Buffer{nullptr, bb.id});
            return 0;
        }

        size_t ret = 0;
        size_t len = 0;
        while((bb.len > 0) && (ret = Http3_Proc(bb))){
            len += ret;
        }
        return len;
    })->onWrite([this](uint64_t id){
        if(statusmap.count(id) == 0){
            return;
        }
        ReqStatus& status = statusmap[id];
        if(!status.req){
            return;
        }
        if(status.flags & (HTTP_RES_COMPLETED | HTTP_CLOSED_F | HTTP_RST)){
            return;
        }
        if(this->rwer->cap(id) > HTTP3_DATA_HEADER_MAX){
            status.rw->Unblock(id);
        }
    })->onError([this](int ret, int code){
        return Error(ret, code);
    });
    std::dynamic_pointer_cast<IQuicCallback>(cb)->onDatagram([this](Buffer&& bb){
        Datagram_Proc(std::move(bb));
    })->onReset([this](uint64_t id, uint32_t error) {
        RstProc(id, error);
    });
    rwer->SetCallback(cb);
}

Proxy3::~Proxy3() {
    //we do this, because deleteLater will not be invoked when vpn_stop
    responsers.erase(pool_key);
}

void Proxy3::Error(int ret, int code) {
    LOGE("(%s) <proxy3> error: %d/%d\n", dumpAddr(rwer->getSrc()).c_str(), ret, code);
    http3_flag |= HTTP3_FLAG_ERROR;
    deleteLater(ret);
}

void Proxy3::Reset(uint64_t id, uint32_t code) {
    return std::dynamic_pointer_cast<QuicBase>(rwer)->reset(id, code);
}

ssize_t Proxy3::DataProc(Buffer& bb){
    HOOK_BPF(this, statusmap, bb);
    if(statusmap.count(bb.id)){
        ReqStatus& status = statusmap[bb.id];
        if(status.flags & HTTP_RES_COMPLETED) {
            LOGD(DHTTP3, "<proxy3> DataProc after closed, id:%d\n", (int)bb.id);
            status.cleanJob = AddJob(([this, id = bb.id]{Clean(id, HTTP3_ERR_STREAM_CREATION_ERROR);}), 0, 0);
            size_t len = bb.len;
            bb.len = 0;
            return (ssize_t)len;
        }
        int cap = status.rw->cap(bb.id);
        if(cap <= 0){
            LOGD(DHTTP3, "[%" PRIu64 "]: <proxy3> (%" PRIu64") the guest's write buff is full (%s) %zd vs %zd\n",
                 status.req->request_id, bb.id, status.req->geturl().c_str(), status.rw->cap(bb.id), bb.len);
            return -1;
        }
        if((size_t)cap < bb.len){
            Buffer cbb = bb;
            cbb.truncate((size_t)cap);
            status.rw->Send(std::move(cbb));
            bb.reserve(cap);
            return cap;
        }
        size_t len = bb.len;
        status.rw->Send(std::move(bb));
        bb.len = 0;
        return (ssize_t)len;
    }else{
        LOGD(DHTTP3, "<proxy3> DataProc not found id: %" PRIu64 "\n", bb.id);
        Reset(bb.id, HTTP3_ERR_STREAM_CREATION_ERROR);
        size_t len = bb.len;
        bb.len = 0;
        return (ssize_t)len;
    }
}

void Proxy3::DatagramProc(Buffer&& bb) {
    // Check if stream exists
    if(statusmap.count(bb.id) == 0) {
        LOGD(DHTTP3, "<proxy3> Datagram for non-existent stream %" PRIu64", dropping\n", bb.id);
        return;
    }

    ReqStatus& status = statusmap[bb.id];
    if(status.flags & (HTTP_RST | HTTP_CLOSED_F)) {
        LOGD(DHTTP3, "<proxy3> DatagramProc after closed, id:%d\n", (int)bb.id);
        return;
    }

    // Forward datagram to the request handler
    status.rw->Send(std::move(bb));
}

void Proxy3::GoawayProc(uint64_t id){
    LOGD(DHTTP3, "<proxy3> [%" PRIu64 "]: goaway\n", id);
    return deleteLater(NOERROR);
}

void Proxy3::SendData(Buffer&& bb) {
    rwer->Send(std::move(bb));
}

void Proxy3::SendDatagram(Buffer&& bb) {
    std::dynamic_pointer_cast<QuicBase>(rwer)->sendDatagram(std::move(bb));
}

uint64_t Proxy3::CreateUbiStream() {
    return std::dynamic_pointer_cast<QuicBase>(rwer)->createUbiStream();
}

uint64_t Proxy3::CreateBiStream() {
    return std::dynamic_pointer_cast<QuicBase>(rwer)->createBiStream();
}

size_t Proxy3::RecvStream(Buffer&& bb) {
    HOOK_BPF(this, statusmap, bb);
    ReqStatus& status = statusmap.at(bb.id);
    assert((status.flags & HTTP_REQ_COMPLETED) == 0);
    if(bb.len == 0){
        status.flags |= HTTP_REQ_COMPLETED;
        LOGD(DHTTP3, "<proxy3> recv data [%" PRIu64 "]: EOF\n", bb.id);
        SendData({nullptr, bb.id});
        return 0;
    }
    ssize_t cap = this->rwer->cap(bb.id) - HTTP3_DATA_HEADER_MAX;
    if(cap <= 0){
        LOGD(DHTTP3, "[%" PRIu64 "]: <proxy3> (%" PRIu64 ") the quic write window is full (%s)\n",
             status.req->request_id, bb.id, status.req->geturl().c_str());
        return 0;
    }
    auto len = std::min(bb.len, (size_t)cap);
    bb.truncate(len);
    LOGD(DHTTP3, "<proxy3> recv data [%" PRIu64 "]: %zu\n", bb.id, len);
    PushData(std::move(bb));
    return len;
}

size_t Proxy3::RecvPacket(Buffer&& bb) {
    HOOK_BPF(this, statusmap, bb);
    ReqStatus& status = statusmap.at(bb.id);
    assert((status.flags & HTTP_REQ_COMPLETED) == 0);
    if(bb.len == 0){
        status.flags |= HTTP_REQ_COMPLETED;
        LOGD(DHTTP3, "<proxy3> recv packet [%" PRIu64 "]: EOF\n", bb.id);
        SendData({nullptr, bb.id});
        return 0;
    }
    auto len = bb.len;
    if(http3_flag & HTTP3_FLAG_H3_DATAGRAM) {
        LOGD(DHTTP3, "<proxy3> recv datagram [%" PRIu64 "]: %zu\n", bb.id, len);
        PushDatagram(std::move(bb));
        return len;
    }
    ssize_t cap = this->rwer->cap(bb.id) - HTTP3_DATA_HEADER_MAX;
    if(cap < (ssize_t)len){
        LOGD(DHTTP3, "[%" PRIu64 "]: <proxy3> (%" PRIu64 ") the quic write window is full (%s)\n",
             status.req->request_id, bb.id, status.req->geturl().c_str());
        return 0;
    }
    LOGD(DHTTP3, "<proxy3> recv packet [%" PRIu64 "]: %zu\n", bb.id, len);
    PushData(std::move(bb));
    return len;
}

void Proxy3::request(std::shared_ptr<HttpReqHeader> req, std::shared_ptr<MemRWer> rw) {
    uint64_t id = maxDataId = std::dynamic_pointer_cast<QuicBase>(rwer)->createBiStream();
    assert((http3_flag & HTTP3_FLAG_GOAWAYED) == 0);
    LOGD(DHTTP3, "<proxy3> request: %s [%" PRIu64"]\n", req->geturl().c_str(), id);
    statusmap[id] = ReqStatus{
        req,
        rw,
        nullptr,
        0,
    };
    ReqStatus& status = statusmap[id];

    Block buff(BUF_LEN);
    memset(buff.data(), 0, BUF_LEN);
    size_t len = qpack_encoder.PackHttp3Req(req, buff.data(), BUF_LEN);
    if(len == 0){
        LOGE("http3 request header too long: %s\n", req->geturl().c_str());
        statusmap.erase(id);
        return response(rw, HttpResHeader::create(S431, sizeof(S431), req->request_id), "");
    }
    size_t pre = variable_encode_len(HTTP3_STREAM_HEADERS) + variable_encode_len(len);
    char* p = (char*) buff.reserve(-(int)pre);
    QuicCursor c(p, pre);
    c.variable_encode(HTTP3_STREAM_HEADERS);
    c.variable_encode(len);
    SendData({std::move(buff), pre + len, id});
    status.cb = IRWerCallback::create()->onWrite([this, id](uint64_t){
        rwer->Unblock(id);
    })->onError([this, id](int ret, int code){
        ReqStatus& status = statusmap.at(id);
        LOGD(DHTTP3, "<proxy3> signal [%d] %" PRIu64 " error %d:%d\n",
             (int)id, status.req->request_id, ret, code);
        status.flags |= HTTP_CLOSED_F;
        status.cleanJob = AddJob(([this, id]{Clean(id, HTTP3_ERR_CONNECT_ERROR);}), 0, 0);
        return;
    });
    if(dynamic_cast<PMemRWer*>(rw.get()) != nullptr) {
        status.cb->onRead([this, id](Buffer&& bb) -> size_t {
            bb.id = id;
            return RecvPacket(std::move(bb));
        });
    } else {
        status.cb->onRead([this, id](Buffer&& bb) -> size_t {
            bb.id = id;
            return RecvStream(std::move(bb));
        });
    }
    status.rw->SetCallback(status.cb);
    idle_timeout.reset();
}

bool Proxy3::reconnect() {
    LOGD(DHTTP3, "<proxy3> connection (%s) attempting migration\n", dumpAddr(rwer->getSrc()).c_str());
    // For QUIC connections, we can attempt migration
    // Trigger migration on the underlying QuicRWer
    if (auto quic_rwer = std::dynamic_pointer_cast<QuicRWer>(rwer)) {
        if (quic_rwer->triggerMigration()){
            LOGD(DHTTP3, "<proxy3> QUIC migration successful, preserving connection\n");
            setIdle(300000);
            return true; // Keep connection for successful migration
        } else {
            LOGE("(%s) <proxy3> QUIC migration failed, need to create new connection\n", dumpAddr(rwer->getSrc()).c_str());
            return false; // Migration failed, upper layer should create new connection
        }
    }
    LOGD(DHTTP3, "<proxy3> Not a QUIC connection, cleaning up\n");
    return false; // Not a QUIC connection, clean up
}

void Proxy3::init(bool enable_push, std::shared_ptr<HttpReqHeader> req, std::shared_ptr<MemRWer> rw) {
    Init();
    if(enable_push) {
        SendMaxPushId(0);
    }
    if(req) {
        request(req, rw);
    }
}

void Proxy3::ResProc(uint64_t id, std::shared_ptr<HttpResHeader> header) {
    if(statusmap.count(id)){
        ReqStatus& status = statusmap[id];
        header->request_id = status.req->request_id;
        if(status.req->ismethod("CONNECT")) {
            header->markTunnel();
        }else if(strcmp(status.req->Dest.protocol, "websocket") == 0){
            header->markWebsocket(status.req->get("Sec-WebSocket-Key"));
        }else if(!header->no_body() && !header->has("Content-Length"))
        {
            header->set("Transfer-Encoding", "chunked");
        }
        rewrite_rproxy_res(status.req, header);
        status.rw->SendHeader(header);
        status.flags |= HTTP_RESPOENSED;
    }else{
        LOGD(DHTTP3, "<proxy3> ResProc not found id: %" PRIu64"\n", id);
        Reset(id, HTTP3_ERR_STREAM_CREATION_ERROR);
    }
}

void Proxy3::ErrProc(int errcode) {
    LOGE("(%s) <proxy3> Http3 error: 0x%08x\n", dumpAddr(rwer->getSrc()).c_str(), errcode);
    deleteLater(errcode);
}

void Proxy3::RstProc(uint64_t id, uint32_t errcode) {
    if(statusmap.count(id)){
        ReqStatus& status = statusmap[id];
        if(errcode){
            LOGE("[%" PRIu64 "]: <proxy3> (%" PRIu64 "): stream reset:%d flags:0x%x\n",
                 status.req->request_id, id, errcode, status.flags);
        }
        status.flags |= HTTP_RST;
        status.cleanJob = AddJob(([this, id, errcode]{Clean(id, errcode);}), 0, 0);
    }
}

void Proxy3::Clean(uint64_t id, uint32_t errcode) {
    if(statusmap.count(id) == 0){
        return;
    }
    data_remain.erase(id);

    ReqStatus& status = statusmap[id];
    if((status.flags & HTTP_RST) == 0 && ((status.flags&HTTP_REQ_COMPLETED) == 0 || (status.flags&HTTP_RES_COMPLETED) == 0)){
        Reset(id, errcode);
    }

    status.rw->SetCallback(nullptr);
    if(status.flags & (HTTP_CLOSED_F | HTTP_RESPOENSED)){
        //do nothing.
    }else{
        response(status.rw, HttpResHeader::create(S500, sizeof(S500), status.req->request_id), "[[internal error]]");
    }
    status.rw->Close();
    statusmap.erase(id);
    setIdle(300000);
}

void Proxy3::setIdle(uint32_t ms) {
    if(statusmap.empty()) {
        LOG("(%s) has no request, start idle timer\n", dumpAddr(rwer->getDst()).c_str());
        idle_timeout = UpdateJob(std::move(idle_timeout), [this]{deleteLater(CONNECT_AGED);}, ms);
    }
}


void Proxy3::deleteLater(uint32_t errcode) {
    http3_flag |= HTTP3_FLAG_CLEANNING;
    responsers.erase(pool_key);
    std::set<uint64_t> keys;
    std::for_each(statusmap.begin(), statusmap.end(), [&keys](auto&& i){ keys.emplace(i.first);});
    for(auto& i: keys){
        Clean(i, errcode);
    }
    idle_timeout.reset();
    assert(statusmap.empty());
    if((http3_flag & HTTP3_FLAG_GOAWAYED) == 0){
        Goaway(maxDataId);
    }
    Server::deleteLater(errcode);
}

void Proxy3::dump_stat(Dumper dp, void* param) {
    dp(param, "Proxy3 %p data id:%" PRIx64"\n"
            "local ctr:%" PRIx64", remote ctr:%" PRIx64", "
            "local eqpack:%" PRIx64", remote eqpack:%" PRIx64", local dqpack:%" PRIx64", remote dqpack:%" PRIx64"\n",
            this, maxDataId, ctrlid_local, ctrlid_remote,
            qpackeid_local, qpackeid_remote, qpackdid_local, qpackdid_remote);
    for(auto& i: statusmap){
        dp(param, "  0x%lx [%" PRIu64 "]: %s %s, flags: 0x%08x\n",
           i.first,
           i.second.req->request_id,
           i.second.req->method,
           i.second.req->geturl().c_str(),
           i.second.flags);
    }
    rwer->dump_status(dp, param);
}

void Proxy3::dump_usage(Dumper dp, void *param) {
    size_t res_usage  = 0;
    for(const auto& i: statusmap) {
        res_usage += sizeof(i.first) + sizeof(i.second);
        if(i.second.rw) {
            res_usage += i.second.rw->mem_usage();
        }
    }
    dp(param, "Proxy3 %p: %zd, resmap: %zd, rwer: %zd\n",
       this, sizeof(*this) + qpack_encoder.get_dynamic_table_size() + qpack_decoder.get_dynamic_table_size(),
       res_usage, rwer->mem_usage());
}
