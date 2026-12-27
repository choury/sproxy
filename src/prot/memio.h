#ifndef MEMIO_H__
#define MEMIO_H__

#include "hook/reflect.h"
#include "rwer.h"
#include <deque>

class HttpResHeader;
struct IMemRWerCallback: std::enable_shared_from_this<IMemRWerCallback> {
    //write_cb act like write, return bytes handled
    std::function<int(Buffer&&)> write_data;
    std::function<void(Signal)> write_signal;
    std::function<void(std::shared_ptr<HttpResHeader>)> write_header = [](std::shared_ptr<HttpResHeader>){};
    std::function<void(uint64_t)> read_cb;
    std::function<ssize_t()> cap_cb;

    template<typename F>
    std::shared_ptr<IMemRWerCallback> onData(F&& f) {
        write_data = std::forward<F>(f);
        return shared_from_this();
    }
    template<typename F>
    std::shared_ptr<IMemRWerCallback> onHeader(F&& f) {
        write_header = std::forward<F>(f);
        return shared_from_this();
    }

    template<typename F>
    std::shared_ptr<IMemRWerCallback> onSignal(F&& f) {
        write_signal = std::forward<F>(f);
        return shared_from_this();
    }

    template<typename F>
    std::shared_ptr<IMemRWerCallback> onWrite(F&& f) {
        read_cb = std::forward<F>(f);
        return shared_from_this();
    }
    template<typename F>
    std::shared_ptr<IMemRWerCallback> onCap(F&& f) {
        cap_cb = std::forward<F>(f);
        return shared_from_this();
    }

    static std::shared_ptr<IMemRWerCallback> create() {
        return std::make_shared<IMemRWerCallback>();
    }
};

class MemRWer: public FullRWer{
protected:
    Addr src;
    Addr dst;
    std::weak_ptr<IMemRWerCallback> _callback;
    CBuffer rb;
    //std::function<void(const sockaddr_storage&)> connectCB = [](const sockaddr_storage&){};
    void connected(const sockaddr_storage& addr);
    virtual void closeHE(RW_EVENT events) override;
    virtual ssize_t Write(std::set<uint64_t>& writed_list) override;
    virtual bool IsConnected() override {
        return true;
    }
    virtual size_t rlength(uint64_t id) override;

public:
    explicit MemRWer(const Addr& src, const Addr& dst, std::shared_ptr<IMemRWerCallback> cb);
    ~MemRWer() override;

    virtual size_t bufsize() {
        return rb.cap();
    }
    virtual void push_data(Buffer&& bb);
    virtual void push_signal(Signal s);
    //virtual void detach();
    virtual void pull(uint64_t id) {
        //let owner call Send to fill the buffer
        LOGD(DRWER, "<MemRWer> <%d> %s pull %d\n",
            getFd(), dumpAddr(src).c_str(), (int)id);
        if (auto cb = callback.lock(); cb) {
            cb->writeCB(id);
        }
        if (!drained()) {
            addEvents(RW_EVENT::WRITE);
        }
    }
    virtual void SendHeader(std::shared_ptr<HttpResHeader> header) {
        if(auto cb = _callback.lock(); cb) {
            cb->write_header(header);
        }
    }
    virtual void Unblock(uint64_t id) override {
        if(auto cb = _callback.lock(); cb) {
            cb->read_cb(id);
        }
        if((flags & (RWER_READING | RWER_CLOSING)) || stats == RWerStats::Error) {
            return;
        }
        if(rlength(id) > 0 || (isEof() && (flags & RWER_EOFDELIVED) == 0)) {
            ConsumeRData(id);
        }
    }

    //void SetConnectCB(std::function<void(const sockaddr_storage&)> connectCB);
    virtual void SetCallback(std::shared_ptr<IRWerCallback> cb) override;
    virtual ssize_t cap(uint64_t id) override;
    virtual void ConsumeRData(uint64_t) override;
    virtual Addr getSrc() const override {
        return src;
    }
    virtual Addr getDst() const override {
        return dst;
    }
    virtual void dump_status(Dumper dp, void* param) override;
    virtual size_t mem_usage() override{
        return sizeof(*this) + wbuff.length();
    }
    void reflect(IVisitor& v) override {
        FullRWer::reflect(v);
        reflect_all(src, dst, wbuff, rb);
    }
};

class PMemRWer: public MemRWer {
protected:
    std::deque<Buffer> rb;
    size_t rlen = 0;
    virtual size_t rlength(uint64_t) override {
        return rlen;
    }
public:
    using MemRWer::MemRWer;

    virtual size_t bufsize() override{
        return BUF_LEN * 2;
    }
    virtual void Send(Buffer&& bb) override;
    virtual void push_data(Buffer&& bb) override;
    virtual void ConsumeRData(uint64_t) override;
    virtual size_t mem_usage() override {
        return sizeof(*this) + wbuff.length() + rlen;
    }
    void reflect(IVisitor& v) override {
        MemRWer::reflect(v);
        reflect_all(rb);
    }
};

#endif
