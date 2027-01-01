#include "guest2.h"
#include "guest_sni.h"
#include "res/responser.h"
#include "misc/config.h"
#include "hook/hook.h"
#include "prot/netio.h"
#include "prot/memio.h"
#include "misc/buffer.h"

#include <assert.h>
#include <inttypes.h>

void Guest2::connection_lost(){
    LOGE("(%s): <guest2> Nothing got too long, so close it\n", dumpAddr(rwer->getSrc()).c_str());
    deleteLater(PEER_LOST_ERR);
}

bool Guest2::wantmore(const ReqStatus& status) {
    if(status.flags&(HTTP_RES_COMPLETED | HTTP_CLOSED_F | HTTP_RST)){
        return false;
    }
    return status.remotewinsize > 0;
}


Guest2::Guest2(std::shared_ptr<RWer> rwer): Requester(rwer) {
    cb = ISocketCallback::create()->onRead([this](Buffer&& bb) -> size_t {
        HOOK_BPF(this, statusmap, bb);
        LOGD(DHTTP2, "<guest2> (%s) read: len:%zu\n", dumpAddr(this->rwer->getSrc()).c_str(), bb.len);
        if(bb.len == 0){
            //EOF
            deleteLater(NOERROR);
            return 0;
        }
        size_t ret = 0;
        size_t len = 0;
        while((bb.len > 0) && (ret = (this->*Http2_Proc)(bb))){
            len += ret;
        }
        if((http2_flag & HTTP2_FLAG_INITED) && localwinsize < 10 * 1024 *1024){
            localwinsize += ExpandWindowSize(0, 10*1024*1024);
        }
        this->connection_lost_job = UpdateJob(
                std::move(this->connection_lost_job),
                [this]{connection_lost();}, 1800000);
        return len;
    })->onWrite([this](uint64_t id){
        if(id == 0){
            for(auto& i : statusmap){
                if(!wantmore(i.second)){
                    continue;
                }
                i.second.rw->pull(i.first);
            }
            return;
        }
        if(statusmap.count(id) == 0){
            LOGD(DHTTP2, "<guest2> pull unknown stream: %" PRIu64 "\n", id);
            return;
        }
        ReqStatus& status = statusmap[id];
        if(!wantmore(status)){
            return;
        }
        status.rw->pull(id);
    })->onError([this](int ret, int code){
        Error(ret, code);
    });
    rwer->SetCallback(cb);
}

Guest2::~Guest2() {
}

void Guest2::Error(int ret, int code){
    LOGE("(%s): <guest2> error: %d/%d\n", dumpAddr(rwer->getSrc()).c_str(), ret, code);
    deleteLater(ret);
}

size_t Guest2::Recv(Buffer&& bb){
    ReqStatus& status = statusmap.at(bb.id);
    assert((status.flags & HTTP_RES_COMPLETED) == 0);
    if(bb.len == 0){
        LOGD(DHTTP2, "<guest2> %" PRIu64 " recv data [%d]: EOF/%d\n",
             status.req->request_id, (int)bb.id, status.remotewinsize);
        PushData({nullptr, bb.id});
        status.flags |= HTTP_RES_COMPLETED;
        if(status.flags & HTTP_REQ_COMPLETED){
            status.cleanJob = AddJob(([this, id = bb.id]{Clean(id, NOERROR);}), 0, 0);
        }
        return 0;
    }
    LOGD(DHTTP2, "<guest2> %" PRIu64 " recv data [%d]: %zu/%d\n",
            status.req->request_id, (int)bb.id, bb.len, status.remotewinsize);
    ssize_t netcap = rwer->cap(bb.id);
    if(status.remotewinsize <= 0 || remotewinsize <= 0 || netcap <= 0) {
        return 0;
    }
    auto len = std::min({bb.len, (size_t)status.remotewinsize, (size_t)remotewinsize, (size_t)netcap});
    if(std::dynamic_pointer_cast<PMemRWer>(status.rw) && len < bb.len) {
        //packet can't be truncated, so drop it.
        return 0;
    }
    bb.truncate(len);
    status.remotewinsize -= bb.len;
    remotewinsize -= bb.len;
    if(status.req->ismethod("HEAD")){
        LOGD(DHTTP2, "<guest2> %" PRIu64 " recv data [%d], HEAD req discard body\n",
                status.req->request_id, (int)bb.id);
        return len;
    }
    PushData(std::move(bb));
    return len;
}

void Guest2::ReqProc(uint32_t id, std::shared_ptr<HttpReqHeader> header) {
    LOGD(DHTTP2, "<guest2> %" PRIu64 " (%s) ReqProc %s\n",
         header->request_id, dumpAddr(rwer->getSrc()).c_str(), header->geturl().c_str());
    if(statusmap.count(id)){
        LOGD(DHTTP2, "<guest2> ReqProc dup id: %d\n", id);
        Reset(id, HTTP2_ERR_STREAM_CLOSED);
        return;
    }
    if(statusmap.size() >= MAX_CONCURRENT_REQS) {
        LOGE("(%s): <guest2> too many concurrent streams: %zd, refuse stream %d\n",
             dumpAddr(rwer->getSrc()).c_str(), statusmap.size(), id);
        Reset(id, HTTP2_ERR_REFUSED_STREAM);
        return;
    }

    auto _cb = response(id);
    std::shared_ptr<MemRWer> rw;
    if(strcmp(header->Dest.protocol, "udp") == 0 || strcmp(header->Dest.protocol, "icmp") == 0) {
        rw = std::make_shared<PMemRWer>(getSrc(), getDst(), _cb);
    } else {
        rw = std::make_shared<MemRWer>(getSrc(), getDst(), _cb);
    }
    statusmap[id] = ReqStatus{
        header,
        rw,
        _cb,
        (int32_t)remoteframewindowsize,
        localframewindowsize,
    };
    ReqStatus& status = statusmap[id];
    if(should_sniff_sni(header, this)) {
        auto res = UnpackHttpRes("HTTP/1.1 200 Connection established" CRLF CRLF);
        res->request_id = id;
        rw->SendHeader(res);
        status.flags = HTTP_REPLIED_F;
        new Guest_sni(status.rw, header);
        return;
    }
    if(!header->ismethod("CONNECT") && strcmp(header->Dest.protocol, "websocket") != 0){
        if(const char* cl = header->get("Content-Length")){
            //RFC 9113 §8.1.1:content-length必须等于DATA帧总长，入口处记录，Data/EndProc强制
            status.expect_len = strtoull(cl, nullptr, 10);
        }
    }
    distribute(status.req, status.rw);
}

void Guest2::DataProc(Buffer&& bb, uint32_t pad_overhead) {
    HOOK_BPF(this, statusmap, bb);
    if(bb.len + pad_overhead == 0)
        return;
    if(statusmap.count(bb.id)){
        ReqStatus& status = statusmap[bb.id];
        if(status.flags & HTTP_REQ_COMPLETED){
            LOG("<guest2> DateProc after closed, id: %" PRIu64"\n", bb.id);
            status.cleanJob = AddJob(([this, id = bb.id]{Clean(id, HTTP2_ERR_STREAM_CLOSED);}), 0, 0);
            return;
        }
        size_t win_len = bb.len + pad_overhead;
        if(win_len > (size_t)status.localwinsize){
            LOG("[%" PRIu64 "]: <guest2> (%" PRIu64") window size error %zu/%d\n",
                status.req->request_id, bb.id, win_len, status.localwinsize);
            status.cleanJob = AddJob(([this, id = bb.id]{Clean(id, HTTP2_ERR_FLOW_CONTROL_ERROR);}), 0, 0);
            return;
        }
        status.localwinsize -= win_len;
        if(bb.len == 0){
            status.localwinsize += ExpandWindowSize(bb.id, pad_overhead);
            return;
        }
        if(status.expect_len >= 0){
            //RFC 9113 §8.1.1:DATA总长超出content-length即malformed，超发字节绝不转发(防走私)
            if(status.recv_len + bb.len > (uint64_t)status.expect_len){
                LOGE("[%" PRIu64 "]: <guest2> body exceeds content-length: %" PRIu64 " + %zu > %" PRId64 "\n",
                     status.req->request_id, status.recv_len, bb.len, status.expect_len);
                status.cleanJob = AddJob(([this, id = bb.id]{Clean(id, HTTP2_ERR_PROTOCOL_ERROR);}), 0, 0);
                return;
            }
            status.recv_len += bb.len;
        }
        auto cap = status.rw->bufsize();
        if ((status.buffer && status.buffer->length() > 0) || (cap < bb.len)) {
            //把多余的数据放到buffer里
            if(status.buffer == nullptr){
                status.buffer = std::make_unique<EBuffer>();
            }
            LOGD(DHTTP2, "<guest2> DataProc put buffer [%" PRIu64"]: %zu/%zd\n", bb.id, bb.len, cap);
            if(status.buffer->put((char*)bb.data(), bb.len) < 0){
                ErrProc(HTTP2_ERR_ENHANCE_YOUR_CALM);
                return;
            }
            if(cap <= 0) {
                return;
            }
            auto id = bb.id;
            bb = status.buffer->get(cap);
            bb.id = id;
            status.buffer->consume(bb.len);
        }
        status.rw->push_data(std::move(bb));
    }else{
        LOGD(DHTTP2, "<guest2> DateProc not found id: %" PRIu64"\n", bb.id);
        Reset(bb.id, HTTP2_ERR_STREAM_CLOSED);
    }
}

void Guest2::EndProc(uint32_t id) {
    LOGD(DHTTP2, "<guest2> [%d]: end of stream\n", id);
    if(statusmap.count(id) == 0){
        return;
    }
    ReqStatus& status = statusmap[id];
    if(status.cleanJob || (status.flags & HTTP_REQ_COMPLETED)){
        return;
    }
    if(status.expect_len >= 0 && status.recv_len != (uint64_t)status.expect_len){
        //RFC 9113 §8.1.1:END_STREAM时DATA总长不等于content-length即malformed，流错误
        LOGE("[%" PRIu64 "]: <guest2> body less than content-length: %" PRIu64 "/%" PRId64 "\n",
             status.req->request_id, status.recv_len, status.expect_len);
        status.cleanJob = AddJob(([this, id]{Clean(id, HTTP2_ERR_PROTOCOL_ERROR);}), 0, 0);
        return;
    }
    status.flags |= HTTP_REQ_COMPLETED;
    if(status.buffer == nullptr || status.buffer->length() == 0){
        status.rw->push_data(Buffer{nullptr, (uint64_t)id});
        if(status.flags & HTTP_RES_COMPLETED){
            status.cleanJob = AddJob(([this, id]{Clean(id, NOERROR);}), 0, 0);
        }
    }
}

std::shared_ptr<IMemRWerCallback> Guest2::response(uint64_t id) {
    return IMemRWerCallback::create()->onHeader([this, id](std::shared_ptr<HttpResHeader> res){
        ReqStatus& status = statusmap.at(id);
        if((status.flags & HTTP_REPLIED_F) && status.req->ismethod("CONNECT")) {
            //200已先行应答，吞掉上游响应头不重复发送
            if(memcmp(res->status, "200", 3) == 0){
                rwer->Unblock(id);
                return;
            }
            status.cleanJob = AddJob(([this, id]{Clean(id, HTTP2_ERR_INTERNAL_ERROR);}), 0, 0);
            return;
        }
        status.req->tracker.emplace_back("header", getmtime());
        LOGD(DHTTP2, "<guest2> get response [%" PRIu64"]: %s\n", id, res->status);
        HttpLog(dumpAddr(rwer->getSrc()), status.req, res);

        Block buff(BUF_LEN);
        Http2_header* const h2header = (Http2_header*) buff.data();
        memset(h2header, 0, sizeof(*h2header));
        h2header->type = HTTP2_STREAM_HEADERS;
        h2header->flags = HTTP2_END_HEADERS_F;
        set32(h2header->id, id);
        size_t len = hpack_encoder.PackHttp2Res(res, h2header + 1, BUF_LEN - sizeof(Http2_header));
        if(len == 0){
            LOGE("http2 response header too long: %" PRIu64 "\n", res->request_id);
            deleteLater(PROTOCOL_ERR);
            return;
        }
        set24(h2header->length, len);
        SendData(Buffer{std::move(buff), len + sizeof(Http2_header), id});

        if(opt.alt_svc){
            AltSvc(id, "", opt.alt_svc);
        }
    })->onData([this, id](Buffer&& bb) -> size_t {
        bb.id = id;
        return Recv(std::move(bb));
    })->onSignal([this, id](Signal s) {
        ReqStatus& status = statusmap.at(id);
        LOGD(DHTTP2, "<guest2> signal [%d] %" PRIu64 ": %d\n",
            (int)id, status.req->request_id, (int)s);
        switch(s){
        case CHANNEL_ABORT:
            status.flags |= HTTP_CLOSED_F;
            status.cleanJob = AddJob(([this, id]{Clean(id, HTTP2_ERR_INTERNAL_ERROR);}), 0, 0);
            return;
        }
    })->onWrite([this, id](uint64_t){
        ReqStatus& status = statusmap.at(id);
        auto cap = status.rw->bufsize();
        if(cap <= 0) {
            return;
        }
        if(status.buffer && status.buffer->length() > 0){
            auto bb = status.buffer->get(cap);
            bb.id = id;
            status.buffer->consume(bb.len);
            cap -= bb.len;
            status.rw->push_data(std::move(bb));
            if(status.buffer->length() == 0 && (status.flags & HTTP_REQ_COMPLETED)) {
                status.rw->push_data(Buffer{nullptr, (uint64_t)id});
                if(status.flags & HTTP_RES_COMPLETED){
                    status.cleanJob = AddJob(([this, id]{Clean(id, NOERROR);}), 0, 0);
                }
            }
        }
        int delta = (status.buffer ? MAX_BUF_LEN - (int)status.buffer->length(): MAX_BUF_LEN) - status.localwinsize;
        if(delta < FRAMEBODYLIMIT/2){
            return;
        }
        rwer->Unblock(id);
        if(delta > FRAMEBODYLIMIT && status.localwinsize <= MAX_BUF_LEN/2){
            LOGD(DHTTP2, "<guest2> [%" PRIu64"] increased local window: %d -> %d\n", id, status.localwinsize, status.localwinsize + delta);
            status.localwinsize += ExpandWindowSize(id, delta);
        }
    })->onCap([this, id]() -> ssize_t{
        ReqStatus& status = statusmap.at(id);
        //h2窗口之外还要受底层连接缓冲容量的限制，避免数据被无限制加密进out_bio
        return std::min<ssize_t>({status.remotewinsize, this->remotewinsize, rwer->cap(id)});
    });
}

void Guest2::Clean(uint32_t id, uint32_t errcode) {
    if(statusmap.count(id) == 0){
        return;
    }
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

void Guest2::RstProc(uint32_t id, uint32_t errcode) {
    Http2Responser::RstProc(id, errcode);
    if(statusmap.count(id)){
        ReqStatus& status = statusmap[id];
        if(errcode){
            LOGE("[%" PRIu64 "]: <guest2> (%d): stream reset:%d flags:0x%x\n",
                status.req->request_id, id, errcode, status.flags);
        }
        status.flags |= HTTP_RST;
        Clean(id, errcode);
    }
}


void Guest2::WindowUpdateProc(uint32_t id, uint32_t size) {
    HOOK_BPF(this, statusmap, id, size);
    if(id){
        if(statusmap.count(id)){
            ReqStatus& status = statusmap[id];
            LOGD(DHTTP2, "<guest2> window size updated [%d]: %d+%d\n", id, status.remotewinsize, size);
            if((uint64_t)status.remotewinsize + size >= (uint64_t)1<<31U){
                status.cleanJob = AddJob(([this, id]{Clean(id, HTTP2_ERR_FLOW_CONTROL_ERROR);}), 0, 0);
                return;
            }
            status.remotewinsize += size;
            if(wantmore(status)){
                status.rw->pull(id);
            }
        }else{
            LOGD(DHTTP2, "<guest2> window size updated [%d]: not found\n", id);
        }
    }else{
        LOGD(DHTTP2, "<guest2> window size updated global: %d+%d\n", remotewinsize, size);
        if((uint64_t)remotewinsize + size >= (uint64_t)1<<31U){
            ErrProc(HTTP2_ERR_FLOW_CONTROL_ERROR);
            return;
        }
        remotewinsize += size;
        if(remotewinsize == (int32_t)size){
            LOGD(DHTTP2, "<guest2> get global window active all frame\n");
            for(auto& i: statusmap){
                ReqStatus& status = i.second;
                if(wantmore(status)){
                    status.rw->pull(i.first);
                }
            }
        }
    }
}

void Guest2::GoawayProc(const Http2_header* header) {
    Http2Responser::GoawayProc(header);
    Goaway_Frame* goaway = (Goaway_Frame *)(header+1);
    uint32_t errcode = get32(goaway->errcode);
    deleteLater(errcode);
}

void Guest2::ErrProc(int errcode) {
    LOGE("(%s): Guest2 http2 error:0x%08x\n", dumpAddr(rwer->getSrc()).c_str(), errcode);
    http2_flag |= HTTP2_FLAG_ERROR;
    deleteLater(errcode);
}

void Guest2::AdjustInitalFrameWindowSize(ssize_t diff) {
    for(auto& i: statusmap){
       i.second.remotewinsize += diff;
    }
}

void Guest2::SendData(Buffer&& bb) {
    rwer->Send(std::move(bb));
}

void Guest2::deleteLater(uint32_t errcode){
    if((http2_flag & HTTP2_FLAG_GOAWAYED) == 0){
        Goaway(recvid, errcode & ERROR_MASK);
    }
    for(auto& i: statusmap){
        i.second.cb = nullptr;
        if((i.second.flags & HTTP_CLOSED_F) == 0) {
            i.second.rw->push_signal(CHANNEL_ABORT);
        }
        i.second.flags |= HTTP_CLOSED_F;
    }
    return Server::deleteLater(errcode);
}


void Guest2::dump_stat(Dumper dp, void* param) {
    dp(param, "Guest2 %p, id: %d my_window: %d, his_window: %d\n",
            this, sendid, this->localwinsize, this->remotewinsize);
    for(auto& i: statusmap){
        dp(param, "  0x%x [%" PRIu64 "]: %s %s my_window: %d, his_window: %d, cap: %d, buffered: %d, time: %dms, flags: 0x%08x [%s]\n",
                i.first, i.second.req->request_id,
                i.second.req->method,
                i.second.req->geturl().c_str(),
                i.second.localwinsize, i.second.remotewinsize,
                (int)i.second.rw->bufsize(),
                i.second.buffer ? (int)i.second.buffer->length() : 0,
                getmtime() - std::get<1>(i.second.req->tracker[0]),
                i.second.flags,
                i.second.req->get("User-Agent"));
    }
    rwer->dump_status(dp, param);
}

void Guest2::dump_usage(Dumper dp, void *param) {
    size_t req_usage  = 0;
    for(const auto& i: statusmap) {
        req_usage += sizeof(i.first) + sizeof(i.second);
        req_usage += i.second.req->mem_usage();
        if(i.second.buffer) {
            req_usage += i.second.buffer->cap();
        }
    }
    dp(param, "Guest2 %p: %zd, reqmap: %zd, rwer: %zd\n",
       this, sizeof(*this) + (header_buffer ? header_buffer->cap : 0) + hpack_decoder.get_dynamic_table_size() + hpack_encoder.get_dynamic_table_size(),
       req_usage, rwer->mem_usage());
}


#ifndef NDEBUG
void Guest2::PingProc(const Http2_header *header){
    LOGD(DHTTP2, "<guest2> ping: window size global: %d/%d\n", localwinsize, remotewinsize);
    return Http2Base::PingProc(header);
}
#endif
