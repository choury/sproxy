#include "sslio.h"
#include "prot/rwer.h"
#include "prot/tls.h"
#include "prot/dns/resolver.h"
#include "misc/config.h"
#include "misc/net.h"
#include "hook/hook.h"

#include <openssl/err.h>
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <inttypes.h>
#ifdef ANDROID_APP
extern std::string getExternalFilesDir();
#endif

#define TLS_BUF_LEN 16368

static SSL_CTX* client_ctx = nullptr;

SslRWerBase::SslRWerBase(SSL_CTX *ctx): wb(TLS_BUF_LEN, 0) {
    sslStats = SslStats::SslAccepting;
    ssl = SSL_new(ctx);
    SSL_set_accept_state(ssl);

    BIO_set_mem_eof_return(in_bio, -1);
    BIO_set_mem_eof_return(out_bio, -1);
    SSL_set_bio(ssl, in_bio, out_bio);
}

SslRWerBase::SslRWerBase(const char *hostname): wb(TLS_BUF_LEN, 0) {
    sslStats = SslStats::SslConnecting;
    if(client_ctx == nullptr) {
        client_ctx = SSL_CTX_new(SSLv23_client_method());
        if (client_ctx == nullptr) {
            LOGF("SSL_CTX_new: %s\n", ERR_error_string(ERR_get_error(), nullptr));
        }
        SSL_CTX_set_keylog_callback(client_ctx, keylog_write_line);
#ifdef ANDROID_APP
        if (SSL_CTX_load_verify_locations(client_ctx, (getExternalFilesDir() + CABUNDLE).c_str(), "/etc/security/cacerts/") != 1)
#else
        if (SSL_CTX_load_verify_locations(client_ctx, CABUNDLE, "/etc/ssl/certs/") != 1)
#endif
            LOGE("SSL_CTX_load_verify_locations: %s\n", ERR_error_string(ERR_get_error(), nullptr));


        if (SSL_CTX_set_default_verify_paths(client_ctx) != 1)
            LOGE("SSL_CTX_set_default_verify_paths: %s\n", ERR_error_string(ERR_get_error(), nullptr));

    }

    ssl = SSL_new(client_ctx);
    if(ssl == nullptr){
        LOGF("SSL_new: %s\n", ERR_error_string(ERR_get_error(), nullptr));
    }
    SSL_set_options(ssl, SSL_OP_NO_SSLv2|SSL_OP_NO_SSLv3);  // 去除支持SSLv2 SSLv3
    SSL_set_read_ahead(ssl, 1);
    SSL_set_connect_state(ssl);
    SSL_set_tlsext_host_name(ssl, hostname);

    BIO_set_mem_eof_return(in_bio, -1);
    BIO_set_mem_eof_return(out_bio, -1);
    SSL_set_bio(ssl, in_bio, out_bio);
    set_server_name(hostname);

    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);

    /* Enable automatic hostname checks */
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    struct sockaddr_storage addr;
    if(storage_aton(hostname, 0, &addr) == 1) {
        addr.ss_family == AF_INET ?
            X509_VERIFY_PARAM_set1_ip(param, (const uint8_t*)(&((struct sockaddr_in*)&addr)->sin_addr), sizeof(struct in_addr))   :
            X509_VERIFY_PARAM_set1_ip(param, (const uint8_t*)(&((struct sockaddr_in6*)&addr)->sin6_addr), sizeof(struct in6_addr));
    } else {
        X509_VERIFY_PARAM_set1_host(param, hostname, strlen(hostname));
    }

    /* Configure a non-zero callback if desired */
    SSL_set_verify(ssl, SSL_VERIFY_PEER, verify_host_callback);
}

SslRWerBase::~SslRWerBase(){
    SSL_free(ssl);
}

void SslRWerBase::sink_out_bio(uint64_t id) {
    size_t len = std::min(wbufsize(), BIO_ctrl_pending(out_bio));
    if (len == 0) {
        return;
    }
    Block buff(len);
    size_t offset = 0;
    do{
        int ret = BIO_read(out_bio, (char*)buff.data() + offset, len - offset);
        LOGD(DSSL, "(%s) BIO_read %d bytes\n", server.c_str(), ret);
        if (ret > 0) {
            offset += ret;
        } else {
            break;
        }
    } while(BIO_ctrl_pending(out_bio) && offset < len);
    HOOK_BPF(this, buff, offset);
    if(offset > 0) {
        write(Buffer{std::move(buff), (size_t)offset, id});
    }
    sink_out_bio(id);
}

int SslRWerBase::sink_in_bio(uint64_t id) {
    size_t len = std::min((size_t)BUF_LEN, rbufsize());
    if (len == 0) {
        return 0;
    }
    Block buff(len);
    ERR_clear_error();
    ssize_t ret = ssl_get_error(ssl, SSL_read(ssl, buff.data(), (int)len));
    LOGD(DSSL, "(%s) SSL_read %d bytes\n", server.c_str(), (int) ret);
    HOOK_BPF(this, buff, ret);
    if (ret > 0) {
        onRead(Buffer{std::move(buff), (size_t) ret, id});
        return 1;
    } else if (ret == 0) {
        assert(BIO_ctrl_pending(in_bio) == 0 && SSL_pending(ssl) == 0);
        sslStats = SslStats::SslEOF;
        return 0;
    } else if (errno != EAGAIN) {
        sslStats = SslStats::SslError;
        onError(SSL_SHAKEHAND_ERR, errno);
    }
    return 0;
}

void SslRWerBase::handleData(const void* data, size_t len) {
    HOOK_BPF(this, std::span<const std::byte>((const std::byte*)data, len));
    if(len > 0) {
        int ret = BIO_write(in_bio, data, (int)len);
        LOGD(DSSL, "(%s) BIO_write %d bytes\n", server.c_str(), ret);
        HOOK_BPF(this, ret);
    } else {
        LOGD(DSSL, "(%s) handleData with nullptr\n", server.c_str());
    }
    switch(sslStats) {
    case SslStats::Idel:
        //it should set to SslStats::SslAccepting or SslStats::SslConnecting in constructor
        abort();
    case SslStats::SslAccepting:
    case SslStats::SslConnecting:
        do_handshake();
    case SslStats::Established:
        while (sslStats == SslStats::Established && sink_in_bio(0));
        break;
    case SslStats::SslEOF: case SslStats::SslError:
        LOGE("(%s) ssl eof/error, discard all data, left: %zd\n", server.c_str(), SSL_pending(ssl) + BIO_ctrl_pending(in_bio));
        break;
    }
}

int SslRWerBase::flush_wb() {
    if (wb.tell() == 0) {
        return 0;
    }
    if (sslStats == SslStats::SslError) {
        errno = EIO;
        return -1;
    }
    ERR_clear_error();
    ssize_t ret = ssl_get_error(ssl, SSL_write(ssl, wb.head(), wb.tell()));
    LOGD(DSSL, "(%s) SSL_write %d/%zd bytes\n", server.c_str(), (int)ret, (ssize_t)wb.tell());
    HOOK_BPF(this, wb, ret);
    if (ret > 0) {
        assert(ret == wb.tell());
        wb.reserve(-ret);
        sink_out_bio(wb_id == UINT64_MAX ? 0 : wb_id);
        wb_id = 0;
        return 0;
    }
    sslStats = SslStats::SslError;
    onError(SSL_SHAKEHAND_ERR, errno);
    return -1;
}

void SslRWerBase::sendData(Buffer&& bb) {
    HOOK_BPF(this, bb);
    if (bb.len == 0) {
        LOGD(DSSL, "(%s) SSL_shutdown\n", server.c_str());
        if (flush_wb() < 0) {
            return;
        }
        SSL_shutdown(ssl);
        sink_out_bio(bb.id);
        return;
    }
    while (bb.len > 0) {
        size_t to_write = std::min(bb.len, (size_t)TLS_BUF_LEN - wb.tell());
        if(to_write > 0) {
            memcpy(wb.data(), bb.data(), to_write);
            wb.reserve(to_write);
            if(wb_id == 0) {
                wb_id = bb.id;
            }else if(wb_id != bb.id && bb.id != 0) {
                wb_id = UINT64_MAX;
            }
            bb.reserve(to_write);
        }
        if (wb.tell() == TLS_BUF_LEN && flush_wb() < 0) {
            return;
        }
    }
}

void SslRWerBase::do_handshake() {
    ERR_clear_error();
    int ret = SSL_do_handshake(ssl);
#ifdef HAVE_ECH
    //必须在ssl_get_error之前peek，它会清空错误队列
    bool ech_rejected = ret <= 0 && ERR_GET_REASON(ERR_peek_error()) == SSL_R_ECH_REJECTED;
#endif
    if(ssl_get_error(ssl, ret) == 1){
        sslStats = SslStats::Established;
        HOOK_BPF(this, server, sslStats, SSL_is_server(ssl));
        LOGD(DSSL, "(%s) ssl handshake success\n", server.c_str());
#ifdef HAVE_ECH
        if(SSL_ech_accepted(ssl)) {
            LOGD(DSSL, "(%s) ech accepted\n", server.c_str());
        }
#endif
        onConnected();
    }else if(errno != EAGAIN){
        sslStats = SslStats::SslError;
        int error = errno;
        HOOK_BPF(this, server, sslStats, error, SSL_is_server(ssl));
        const char* sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
        LOGE("(%s): ssl %s error:%s sni:<%s>\n", server.c_str(), SSL_is_server(ssl)?"accept":"connect", strerror(error),
             sni ? sni : "none");
#ifdef HAVE_ECH
        if(ech_rejected) {
            //服务端无法解密ech(通常是DNS里的配置已轮换)，取retry configs更新缓存供下次连接使用
            const uint8_t* retry_configs = nullptr;
            size_t retry_configs_len = 0;
            SSL_get0_ech_retry_configs(ssl, &retry_configs, &retry_configs_len);
            update_ech_cache(server.c_str(), retry_configs, retry_configs_len);
            LOGE("(%s): ech rejected by server, %s\n", server.c_str(),
                 retry_configs_len ? "retry configs cached" : "server rolled back ech support");
        }
#endif
        onError(SSL_SHAKEHAND_ERR, error);
    }
    sink_out_bio(0);
}

bool SslRWerBase::isConnected() {
    return sslStats == SslStats::Established;
}

bool SslRWerBase::isEof() {
    return sslStats == SslStats::SslEOF;
}

void SslRWerBase::get_alpn(const unsigned char **s, unsigned int * len){
    SSL_get0_alpn_selected(ssl, s, len);
}

int SslRWerBase::set_alpn(const unsigned char *s, unsigned int len){
    ERR_clear_error();
    return ssl_get_error(ssl, 1 - abs(SSL_set_alpn_protos(ssl, s, len)));
}

void SslRWerBase::set_hostname_callback(int (* cb)(SSL *, int *, void*), void* arg){
//    SSL_callback_ctrl(ssl, SSL_CTRL_SET_TLSEXT_SERVERNAME_CB, cb);
    SSL_CTX *ctx = SSL_get_SSL_CTX(ssl);
    SSL_CTX_set_tlsext_servername_callback(ctx, cb);
    SSL_CTX_set_tlsext_servername_arg(ctx, arg);
}

void SslRWerBase::set_server_name(const std::string& arg) {
    server = arg;
}

void SslRWerBase::dump(Dumper dp, void *param) {
    dp(param, "Ssl (%s): rbio: %zu, wb: %zu, wbio: %zu, sslStats: %d (%s)\n",
       server.c_str(), SSL_pending(ssl) + BIO_ctrl_pending(in_bio), (size_t)wb.tell(), BIO_ctrl_pending(out_bio),
       (int)sslStats, SSL_state_string_long(ssl));
}

SslRWer::SslRWer(const Destination& dest, std::shared_ptr<IRWerCallback> cb):
        SslRWerBase(dest.addr.hostname), StreamRWer(dest, std::move(cb))
{
        assert(this->protocol == Protocol::TCP);
}

void SslRWer::apply_ech() {
#ifdef HAVE_ECH
    sockaddr_storage addr{};
    if(storage_aton(server.c_str(), 0, &addr) == 1) {
        return; //IP直连没有SNI，ech无意义
    }
    if(!ech_config.empty()) {
        if(SSL_set1_ech_config_list(ssl, (const uint8_t*)ech_config.data(), ech_config.size()) == 1) {
            //ECH仅在TLS1.3中定义
            SSL_set_min_proto_version(ssl, TLS1_3_VERSION);
            LOGD(DSSL, "(%s) offer ech, config: %zd bytes\n", server.c_str(), ech_config.size());
        }else{
            LOGE("(%s) invalid ech config list, fallback to plain sni\n", server.c_str());
            ERR_clear_error();
        }
    }else if(opt.ech_mode == Auto) {
        SSL_set_enable_ech_grease(ssl, 1);
        LOGD(DSSL, "(%s) offer grease ech\n", server.c_str());
    }
#endif
}

void SslRWer::write(Buffer&& bb) {
    LOGD(DSSL, "(%s) send %zd bytes to fd %d, id: %" PRIu64"\n", server.c_str(), bb.len, getFd(), bb.id);
    addEvents(RW_EVENT::WRITE);
    if(wbuff.put(std::move(bb)) < 0){
        LOGE("ERROR wbuff overflow, drop data and close the connection: %d, id: %" PRIu64"\n",
             getFd(), bb.id);
        ErrorHE(PROTOCOL_ERR, BUFFER_FULL_ERR);
    }
}

void SslMer::write(Buffer&& bb) {
    //bb.id = id;
    LOGD(DSSL, "(%s) send %zd bytes to mem, id: %" PRIu64"\n", server.c_str(), bb.len, bb.id);
    addEvents(RW_EVENT::WRITE);
    if(wbuff.put(std::move(bb)) < 0){
        LOGE("ERROR wbuff overflow, drop data and close the connection: %d, id: %" PRIu64"\n",
             getFd(), bb.id);
        ErrorHE(PROTOCOL_ERR, BUFFER_FULL_ERR);
    }
}

void SslRWer::onRead(Buffer&& bb) {
    rb.put(std::move(bb));
}

void SslMer::onRead(Buffer&& bb) {
    rb.put(std::move(bb));
}

void SslRWer::onConnected() {
    connected(addrs.front());
}

void SslMer::onConnected() {
    connected({});
}

void SslRWer::onError(int type, int code) {
    ErrorHE(type, code);
}

void SslMer::onError(int type, int code) {
    ErrorHE(type, code);
}

void SslRWer::ReadData() {
    assert(stats == RWerStats::Connected);
    char buff[BUF_LEN];
    while(true) {
        size_t left = rb.cap();
        if (left == 0) {
            break;
        }
        ssize_t ret = read(this->getFd(), buff, std::min(sizeof(buff), left));
        LOGD(DSSL, "(%s) read %d/%zd bytes from fd %d\n", server.c_str(), (int)ret, left, getFd());
        if (ret > 0) {
            handleData(buff, (size_t)ret);
            //StreamRWer::ConsumeRData(0);
            continue;
        } else if (ret == 0) {
            if(SSL_pending(ssl) + BIO_ctrl_pending(in_bio) > 0) {
                handleData(nullptr, 0);
            }else{
                stats = RWerStats::ReadEOF;
                delEvents(RW_EVENT::READ);
            }
            break;
        } else if (errno == EAGAIN) {
            break;
        }
        ErrorHE(SOCKET_ERR, errno);
        return;
    }
    StreamRWer::ConsumeRData(0);
}

void SslRWer::waitconnectHE(RW_EVENT events) {
    if (!!(events & RW_EVENT::ERROR)) {
        int error = this->checkSocket(__PRETTY_FUNCTION__ );
        this->con_failed_job = UpdateJob(std::move(this->con_failed_job),
                                         ([this, error]{connectFailed(error);}), 0);
        return;
    }
    if (!!(events & RW_EVENT::WRITE)) {
        LOGD(DSSL, "(%s) connected from fd %d, start handshark\n", server.c_str(), getFd());
        assert(!this->addrs.empty());
        setEvents(RW_EVENT::READWRITE);
        stats = RWerStats::Connected;
        this->con_failed_job = UpdateJob(std::move(this->con_failed_job),
                                         [this]{connectFailed(ETIMEDOUT);}, 2000);
        handleEvent = (void (Ep::*)(RW_EVENT))&SslRWer::defaultHE;
        apply_ech();
        do_handshake();
    }
}

void SslRWer::Send(Buffer&& bb) {
    assert((this->flags & RWER_SHUTDOWN) == 0);
    if(this->stats == RWerStats::Error || sslStats == SslStats::SslError) {
        return;
    }
    sendData(std::move(bb));
    if (wb.tell() > 0 && sslStats != SslStats::SslError) {
        addEvents(RW_EVENT::WRITE);
    }
}

void SslMer::Send(Buffer&& bb) {
    assert((this->flags & RWER_SHUTDOWN) == 0);
    if(this->stats == RWerStats::Error || sslStats == SslStats::SslError) {
        return;
    }
    sendData(std::move(bb));
    if (wb.tell() > 0 && sslStats != SslStats::SslError) {
        addEvents(RW_EVENT::WRITE);
    } 
}


void SslMer::push_data(Buffer&& bb) {
    assert(stats != RWerStats::ReadEOF);
    if(isEof()) {
        //shutdown by ssl, discard all data after that
        return;
    }
    LOGD(DSSL, "(%s) read %d bytes from peer\n", server.c_str(), (int)bb.len);
    if(bb.len == 0){
        stats = RWerStats::ReadEOF;
    } else {
        handleData(bb.data(), bb.len);
    }
    bb.len = 0;
    addEvents(RW_EVENT::READ);
}

void SslRWer::dump_status(Dumper dp, void *param) {
    SocketRWer::dump_status(dp, param);
    dump(dp, param);
}

void SslMer::dump_status(Dumper dp, void *param) {
    MemRWer::dump_status(dp, param);
    dump(dp, param);
}
