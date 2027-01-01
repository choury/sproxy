#ifndef SSL_IO_H_
#define SSL_IO_H_

#include "hook/reflect.h"
#include "netio.h"
#include "memio.h"
#include "misc/net.h"
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>

class SslRWerBase {
protected:
    SslStats sslStats = SslStats::Idel;
    SSL *ssl = nullptr;
    Block wb;
    uint64_t wb_id = 0;
    BIO* in_bio = BIO_new(BIO_s_mem());
    BIO* out_bio = BIO_new(BIO_s_mem());
    std::string server;

    bool isConnected();
    bool isEof();
    int sink_in_bio(uint64_t id);
    void sink_out_bio(uint64_t id);
    int flush_wb();
    void do_handshake();

    virtual void write(Buffer&& bb) = 0;
    virtual size_t rbufsize() = 0;
    virtual size_t wbufsize() = 0;
    virtual void onRead(Buffer&& bb) = 0;
    virtual void onError(int type, int code) = 0;
    virtual void onConnected() = 0;
    virtual void handleData(const void* data, size_t len);
    virtual void sendData(Buffer&& bb);
public:
    explicit SslRWerBase(SSL_CTX* ctx);
    explicit SslRWerBase(const char* hostname);
    virtual ~SslRWerBase();

    void get_alpn(const unsigned char **s, unsigned int * len);
    int set_alpn(const unsigned char *s, unsigned int len);
    void set_hostname_callback(int (* cb)(SSL *, int *, void*), void* arg);
    void set_server_name(const std::string& arg);
    virtual void dump(Dumper dp, void* param);
    virtual size_t mem_usage() {
        BUF_MEM *in_mem, *out_mem;
        BIO_get_mem_ptr(in_bio, &in_mem);
        BIO_get_mem_ptr(out_bio, &out_mem);
        return sizeof(*this) + in_mem->max + out_mem->max;
    }
    virtual void reflect(IVisitor& v) {
        reflect_all(sslStats, server);
    }
};

class SslRWer: public SslRWerBase, public StreamRWer{
protected:
    virtual size_t rbufsize() override {
        return rb.cap();
    }
    virtual size_t wbufsize() override {
        return wbuff.cap();
    }
    virtual void write(Buffer&& bb) override;
    virtual void onRead(Buffer&& bb) override;
    virtual void onError(int type, int code) override;
    virtual void onConnected() override;

    virtual size_t rlength(uint64_t id) override {
        return SSL_pending(ssl) + BIO_ctrl_pending(in_bio) + StreamRWer::rlength(id);
    }
    virtual ssize_t cap(uint64_t id) override {
        ssize_t cap = StreamRWer::cap(id) - (ssize_t)BIO_ctrl_pending(out_bio) - (ssize_t)wb.tell();
        return cap > 0 ? cap : 0;
    }
    virtual void waitconnectHE(RW_EVENT events) override;
    //握手前应用DNS查到的ech配置(或GREASE)，仅在客户端连接上调用
    void apply_ech();
    virtual void ConsumeRData(uint64_t id) override {
        if(sslStats != SslStats::Established && sslStats != SslStats::SslEOF) {
            delEvents(RW_EVENT::READ);
            return;
        }
        while(sink_in_bio(id));
        StreamRWer::ConsumeRData(id);
    }
    virtual ssize_t Write(std::set<uint64_t>& writed_list) override {
        if(flush_wb() < 0) {
            return -1;
        }
        return StreamRWer::Write(writed_list);
    }
public:
    SslRWer(SSL_CTX* ctx, int fd, const sockaddr_storage* peer, std::shared_ptr<IRWerCallback> cb):
            SslRWerBase(ctx), StreamRWer(fd, peer, std::move(cb))
    {
        set_server_name(storage_ntoa(peer));
    }

    SslRWer(const Destination& dest, std::shared_ptr<IRWerCallback> cb);
    virtual void ReadData() override;
    virtual void Send(Buffer&& bb) override;

    virtual bool drained() override {
        sink_out_bio(0);
        return wbuff.empty() && BIO_ctrl_pending(out_bio) == 0 && wb.tell() == 0;
    }

    virtual bool isTls() override {
        return true;
    }
    virtual bool isEof() override {
        return StreamRWer::isEof() || SslRWerBase::isEof();
    }
    virtual bool IsConnected() override {
        return isConnected();
    }
    virtual void dump_status(Dumper dp, void* param) override;
    void reflect(IVisitor& v) override {
        SslRWerBase::reflect(v);
        StreamRWer::reflect(v);
    }
};

class SslMer: public SslRWerBase, public MemRWer {
protected:
    virtual size_t rbufsize() override {
        return rb.cap();
    }
    virtual size_t wbufsize() override {
        return wbuff.cap();
    }
    virtual ssize_t cap(uint64_t id) override {
        ssize_t cap = MemRWer::cap(id) - (ssize_t)BIO_ctrl_pending(out_bio) - (ssize_t)wb.tell();
        return cap > 0 ? cap : 0;
    }
    virtual void write(Buffer&& bb) override;
    virtual void onRead(Buffer&& bb) override;
    virtual void onError(int type, int code) override;
    virtual void onConnected() override;

    virtual size_t rlength(uint64_t id) override {
        return SSL_pending(ssl) + BIO_ctrl_pending(in_bio) + MemRWer::rlength(id);
    }
    virtual void ConsumeRData(uint64_t id) override {
        if(sslStats != SslStats::Established && sslStats != SslStats::SslEOF) {
            delEvents(RW_EVENT::READ);
            return;
        }
        while(sink_in_bio(id));
        MemRWer::ConsumeRData(id);
        if(rlength(0) == 0) {
            delEvents(RW_EVENT::READ);
        }
    }
    virtual ssize_t Write(std::set<uint64_t>& writed_list) override {
        if(flush_wb() < 0) {
            return -1;
        }
        return MemRWer::Write(writed_list);
    }
public:
    SslMer(SSL_CTX* ctx, const Addr& src, const Addr& dst,
        std::shared_ptr<IMemRWerCallback> _cb):
      SslRWerBase(ctx), MemRWer(src, dst, std::move(_cb))
    {
        set_server_name(src.hostname);
    }
    virtual bool drained() override {
        sink_out_bio(0);
        return wbuff.empty() && BIO_ctrl_pending(out_bio) == 0 && wb.tell() == 0;
    }
    virtual void push_data(Buffer&& bb) override;
    void Send(Buffer&& bb) override;

    virtual bool isTls() override {
        return true;
    }

    virtual bool isEof() override {
        return MemRWer::isEof() || SslRWerBase::isEof();
    }
    virtual bool IsConnected() override {
        return isConnected();
    }
    virtual void dump_status(Dumper dp, void* param) override;
    void reflect(IVisitor& v) override {
        SslRWerBase::reflect(v);
        MemRWer::reflect(v);
    }
};


#endif
