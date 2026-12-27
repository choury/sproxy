#ifndef PROXY3_H__
#define PROXY3_H__

#include "responser.h"
#include "hook/reflect.h"
#include "prot/http3/http3.h"
#include "misc/job.h"

class QuicRWer;
class Proxy3:public Responser, public Http3Requster {
    struct ReqStatus{
        std::shared_ptr<HttpReqHeader> req;
        std::shared_ptr<MemRWer>       rw;
        std::shared_ptr<IRWerCallback> cb;
        uint32_t flags = 0;
        Job      cleanJob = nullptr;
        void reflect(IVisitor& v) {
            reflect_all(req, rw, flags);
        }
    };

    std::map<uint64_t, ReqStatus> statusmap;
    uint64_t maxDataId = 0;
    Job idle_timeout = nullptr;
protected:
    virtual void Error(int ret, int code);
    virtual void deleteLater(uint32_t errcode) override;

    virtual void GoawayProc(uint64_t id) override;
    virtual void ResProc(uint64_t id, std::shared_ptr<HttpResHeader> res)override;
    virtual void SendData(Buffer&& bb)override;
    virtual ssize_t DataProc(Buffer& bb)override;
    virtual void DatagramProc(Buffer&& bb)override;
    virtual void ErrProc(int errcode)override;
    virtual void Reset(uint64_t id, uint32_t code)override;
    virtual uint64_t CreateUbiStream() override;
    virtual uint64_t CreateBiStream() override;
    virtual void SendDatagram(Buffer&& bb)override;

    void RstProc(uint64_t id, uint32_t errcode);
    void Clean(uint64_t id, uint32_t errcode);
    size_t RecvStream(Buffer&& bb);
    size_t RecvPacket(Buffer&& bb);
    virtual void setIdle(uint32_t ms);
public:
    explicit Proxy3(std::shared_ptr<RWer> rwer);
    virtual ~Proxy3() override;
    std::string pool_key;

    virtual void request(std::shared_ptr<HttpReqHeader> req, std::shared_ptr<MemRWer> rw)override;
    virtual bool reconnect() override;

    virtual void dump_stat(Dumper dp, void* param) override;
    virtual void dump_usage(Dumper dp, void* param) override;

    void init(bool enable_push, std::shared_ptr<HttpReqHeader> req, std::shared_ptr<MemRWer> rw);
    void reflect(IVisitor& v) override {
        Responser::reflect(v);
        Http3Requster::reflect(v);
        reflect_all(statusmap, maxDataId);
    }
};

#endif
