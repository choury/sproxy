//
// Created by choury on 2022/3/18.
//

#ifndef SPROXY_GUEST3_H
#define SPROXY_GUEST3_H

#include "requester.h"
#include "hook/reflect.h"
#include "prot/http3/http3.h"
#include "misc/job.h"

class MemRWer;
class QuicRWer;
class QuicMer;
class Guest3: public Requester, public Http3Responser {
    struct ReqStatus{
        std::shared_ptr<HttpReqHeader>    req;
        std::shared_ptr<MemRWer>          rw;
        std::shared_ptr<IMemRWerCallback> cb;
        int64_t  expect_len = -1; //请求声明的content-length，-1表示未声明，按RFC 9114 §4.1.2校验
        uint64_t recv_len = 0;    //已收到的流内数据总长
        uint32_t flags = 0;
        Job      cleanJob = nullptr;
        void reflect(IVisitor& v) {
            reflect_all(req, rw, expect_len, recv_len, flags);
        }
    };

    std::map<uint64_t, ReqStatus> statusmap;
    uint64_t maxDataId = 0;
    bool mitmProxy = false;
protected:
    virtual void Error(int ret, int code);
    virtual void deleteLater(uint32_t errcode) override;

    virtual void GoawayProc(uint64_t id) override;
    virtual void ReqProc(uint64_t id, std::shared_ptr<HttpReqHeader> res)override;
    virtual void SendData(Buffer&& bb)override;
    virtual ssize_t DataProc(Buffer& bb)override;
    virtual void DatagramProc(Buffer&& bb)override;
    virtual void ErrProc(int errcode)override;
    virtual void Reset(uint64_t id, uint32_t code)override;
    virtual uint64_t CreateUbiStream() override;
    virtual uint64_t CreateBiStream() override;
    virtual void SendDatagram(Buffer&& bb)override;

    void init();
    void connected();
    size_t RecvStream(Buffer&& bb);
    size_t RecvPacket(Buffer&& bb);
    virtual std::shared_ptr<IMemRWerCallback> response(uint64_t id) override;
    void RstProc(uint64_t id, uint32_t errcode);
    void Clean(uint64_t id, uint32_t errcode);
public:
    //explicit Guest3(int fd, const sockaddr_storage* addr, SSL_CTX* ctx, QuicMgr* quicMgr);
    explicit Guest3(std::shared_ptr<QuicRWer> rwer);
    explicit Guest3(std::shared_ptr<QuicMer> rwer);
    virtual ~Guest3() override;

    //AddInitData经由walkPacket原地解密：独占时零拷贝，共享时COW自动分裂
    void AddInitData(Buffer&& buff);

    virtual void dump_stat(Dumper dp, void* param) override;
    virtual void dump_usage(Dumper dp, void* param) override;
    void reflect(IVisitor& v) override {
        Requester::reflect(v);
        Http3Responser::reflect(v);
        reflect_all(statusmap, maxDataId, mitmProxy);
    }
};

#endif //SPROXY_GUEST3_H
