//
// Created by choury on 2021/6/20.
//
#include "quicio.h"
#include "quic_server.h"
#include "quic_pack.h"
#include "quic_qos.h"
#include "misc/buffer.h"
#include "misc/net.h"
#include "misc/defer.h"
#include "misc/config.h"
#include "prot/tls.h"
#include "prot/multimsg.h"
#include "prot/dns/resolver.h"
#include <openssl/err.h>
#include <unistd.h>
#include <assert.h>
#include <inttypes.h>

#include <algorithm>
#include <random>

#if __ANDROID__
extern std::string getExternalFilesDir();
#endif

/*TODO:
 * 多地址，失败轮询重试
 */

static uint8_t getPacketType(OSSL_ENCRYPTION_LEVEL level) {
    switch(level){
    case ssl_encryption_initial:
        return QUIC_PACKET_INITIAL;
    case ssl_encryption_early_data:
        return QUIC_PACKET_0RTT;
    case ssl_encryption_handshake:
        return QUIC_PACKET_HANDSHAKE;
    case ssl_encryption_application:
        return QUIC_PACKET_1RTT;
    default:
        abort();
    }
}

void QuicBase::dropkey(OSSL_ENCRYPTION_LEVEL level) {
    assert(level != ssl_encryption_application);
    if(!contexts[level].hasKey){
        return;
    }
    LOGD(DQUIC, "drop key for level: %d\n", level);
    contexts[level].hasKey = false;
    quic_secret_release(&contexts[level].read_secret);
    quic_secret_release(&contexts[level].write_secret);
    qos->KeyLost(level);
}

QuicBase::quic_context* QuicBase::getContext(uint8_t type) {
    switch(type){
    case QUIC_PACKET_INITIAL:
        return &contexts[ssl_encryption_initial];
    case QUIC_PACKET_HANDSHAKE:
        return &contexts[ssl_encryption_handshake];
    case QUIC_PACKET_0RTT:
        return &contexts[ssl_encryption_early_data];
    case QUIC_PACKET_1RTT:
        return &contexts[ssl_encryption_application];
    default:
        abort();
    }
}

int QuicBase::set_encryption_secrets(SSL *ssl, OSSL_ENCRYPTION_LEVEL level,
                                     const uint8_t *read_secret,
                                     const uint8_t *write_secret, size_t secret_len) {
    uint32_t cipher = SSL_CIPHER_get_id(SSL_get_current_cipher(ssl));
    LOGD(DQUIC, "set_secret: level %d, len: %zd, cipher: 0x%X\n",
         level, secret_len, cipher);
    QuicBase* rwer = (QuicBase *)SSL_get_app_data(ssl);
    // assert(secret_len <= 32);
    if (quic_secret_set_key(&rwer->contexts[level].read_secret, (const char *)read_secret, cipher, rwer->chosen_version) < 0 ||
        quic_secret_set_key(&rwer->contexts[level].write_secret, (const char *)write_secret, cipher, rwer->chosen_version) < 0)
    {
        return 0;
    }
    rwer->qos->KeyGot(level);
    rwer->contexts[level].hasKey = true;
    if(rwer->ctx) {
        //drop init key if client mode
        rwer->dropkey(ssl_encryption_initial);
    }
    return 1;
}

int QuicBase::set_read_secret(SSL* ssl,
                              enum ssl_encryption_level_t level,
                              const SSL_CIPHER* cp,
                              const uint8_t* secret, size_t secret_len) {
    uint32_t cipher = SSL_CIPHER_get_id(cp);
    LOGD(DQUIC, "set_read_secret: level %d, len: %zd, cipher: 0x%X\n",
         level, secret_len, cipher);
    QuicBase* rwer = (QuicBase*)SSL_get_app_data(ssl);
    if(quic_secret_set_key(&rwer->contexts[level].read_secret, (const char*)secret, cipher, rwer->chosen_version) < 0) {
        return 0;
    }
    rwer->qos->KeyGot(level);
    rwer->contexts[level].hasKey = true;
    if(rwer->ctx) {
        //drop init key if client mode
        rwer->dropkey(ssl_encryption_initial);
    }
    return 1;
}

int QuicBase::set_write_secret(SSL* ssl,
                               enum ssl_encryption_level_t level,
                               const SSL_CIPHER* cp,
                               const uint8_t* secret, size_t secret_len) {
    uint32_t cipher = SSL_CIPHER_get_id(cp);
    LOGD(DQUIC, "set_write_secret: level %d, len: %zd, cipher: 0x%X\n",
         level, secret_len, cipher);
    QuicBase* rwer = (QuicBase*)SSL_get_app_data(ssl);
    if(quic_secret_set_key(&rwer->contexts[level].write_secret, (const char*)secret, cipher, rwer->chosen_version) < 0) {
        return 0;
    }
    //we set hasKey on read_secret
    return 1;
}



size_t QuicBase::envelopLen(OSSL_ENCRYPTION_LEVEL level, uint64_t pn, uint64_t ack, size_t len){
    (void)pn;
    (void)ack;
    switch(level){
    case ssl_encryption_initial:
        return 7 /*flags(1)+version(4)+dcid_len(1)+scid_len(1)*/
            + hisids[hisid_idx].length() + myids[myid_idx].length()
               + variable_encode_len(initToken.length()) + initToken.length()
            + variable_encode_len(len) + 4 /*packet number*/ + 16/*crypto tag*/;
    case ssl_encryption_early_data:
    case ssl_encryption_handshake:
        return 7 + hisids[hisid_idx].length() + myids[myid_idx].length()
               + variable_encode_len(len) + 4 + 16;
    case ssl_encryption_application:
        return 1 + hisids[hisid_idx].length() + 4 + 16;
    }
    return 0;
}

size_t QuicBase::envelop(OSSL_ENCRYPTION_LEVEL level, uint64_t pn, uint64_t ack,
                         const char* in, size_t len, void* out, size_t out_cap) {
    quic_pkt_header header;
    header.type = getPacketType(level);
    header.dcid = hisids[hisid_idx];
    header.scid = myids[myid_idx];
    header.version = chosen_version;
    header.token = initToken;

    header.pn = pn;
    header.pn_length = 4;
    header.pn_base = ack;
    const quic_secret* secret = &contexts[level].write_secret;

    QuicCursor out_cursor((char*)out, out_cap);
    size_t packet_len = encode_packet(cursor(in, len), &header, secret, out_cursor);
    if(packet_len == 0){
        return 0;
    }
    //RFC 9000 §14.1: 携带Initial包的数据报至少1200字节，客户端与服务端都需填充
    //填充目标受out_cap约束：PMTU缩小后每包区域可能小于1200
    if(header.type == QUIC_PACKET_INITIAL && packet_len < QUIC_INITIAL_LIMIT){
        size_t target = out_cap < (size_t)QUIC_INITIAL_LIMIT ?
                        out_cap : (size_t)QUIC_INITIAL_LIMIT;
        memset((char*)out + packet_len, 0, target - packet_len);
        packet_len = target;
    }
    if(header.type == QUIC_PACKET_1RTT){
        LOGD(DQUIC, " <- %s [%" PRIu64"], type: 0x%02x, length: %d\n",
             dumpHex(header.scid.data(), header.scid.length()).c_str(),
             header.pn, header.type, (int) packet_len);
    }else {
        LOGD(DQUIC, "%s <- %s [%" PRIu64"], type: 0x%02x, length: %d\n",
             dumpHex(header.dcid.data(), header.dcid.length()).c_str(),
             dumpHex(header.scid.data(), header.scid.length()).c_str(),
             header.pn, header.type, (int) packet_len);
    }
    return packet_len;
}


std::list<quic_packet_pn> QuicBase::send(OSSL_ENCRYPTION_LEVEL level,
                                         uint64_t pn, uint64_t ack,
                                         std::list<quic_frame>& pend_frames, size_t window)
{
    if(migrating){
        //路径迁移中:旧socket已失效，跳过打包，待triggerMigration成功后恢复
        return {};
    }
    size_t envLen = envelopLen(level, pn, ack, std::min(his_max_payload_size, window));
    assert(window > envLen);

    size_t bufleft = getWritableSize();
    if(his_max_payload_size > bufleft){
        LOGD(DQUIC, "bufleft is too small: %zd vs %zd\n", bufleft, his_max_payload_size);
        return {};
    }
    size_t max_iov = std::min((size_t)100, bufleft/his_max_payload_size);
    std::list<quic_packet_pn> sent_packets;
    sent_packets.emplace_back(quic_packet_pn{{pn++, envLen}, {}});
    do {
        auto& packet = sent_packets.back();
        quic_frame& frame = pend_frames.front();
        uint64_t type = frame.type;
        ssize_t left = his_max_payload_size - packet.meta.sent_bytes;
        if(left < (int)pack_frame_len(frame)){
            if (type == QUIC_FRAME_CRYPTO && left >= 20){
                // [off, off+len) -> [off, off + left - 20) + [off + left - 20, off+len)
                quic_frame fframe{type};
                fframe.crypto.offset = frame.crypto.offset + left - 20;
                fframe.crypto.length = frame.crypto.length - left + 20;
                fframe.crypto.buffer = new Buffer(*frame.crypto.buffer);
                fframe.crypto.buffer->reserve(left - 20);
                frame.crypto.length = left - 20;
                pend_frames.insert(std::next(pend_frames.begin()), std::move(fframe));
            } else if ((type >= QUIC_FRAME_STREAM_START_ID && type <= QUIC_FRAME_STREAM_END_ID) && left >= 30) {
                // [off, off+len) -> [off, off + left - 30) + [off + left - 30, off+len)
                quic_frame fframe{type | QUIC_FRAME_STREAM_OFF_F};
                fframe.stream.id = frame.stream.id;
                fframe.stream.offset = frame.stream.offset + left - 30;
                fframe.stream.length = frame.stream.length - left + 30;
                fframe.stream.buffer = new Buffer(*frame.stream.buffer);
                fframe.stream.buffer->reserve(left - 30);
                frame.stream.length = left - 30;
                frame.type &= ~QUIC_FRAME_STREAM_FIN_F;
                pend_frames.insert(std::next(pend_frames.begin()), std::move(fframe));
            } else if(packet.frames.empty() && (frame.type == QUIC_FRAME_DATAGRAM || frame.type == QUIC_FRAME_DATAGRAM_LEN)){
                LOGD(DQUIC, "drop too large datagram frame: %zd vs %zd\n", pack_frame_len(frame), his_max_payload_size);
                pend_frames.pop_front();
                break;
            } else if(window < packet.meta.sent_bytes) {
                break;
            } else {
                assert(!packet.frames.empty());
                window -= packet.meta.sent_bytes;
                sent_packets.emplace_back(quic_packet_pn{{pn++, envLen}, {}});
                continue;
            }
        }
        if (type >= QUIC_FRAME_STREAM_START_ID && type <= QUIC_FRAME_STREAM_END_ID) {
            packet.meta.streamIds.emplace(frame.stream.id);
        }
        packet.meta.ack_eliciting |=  is_ack_eliciting(frame);
        packet.meta.in_flight |=  packet.meta.ack_eliciting || frame.type == QUIC_FRAME_PADDING;
        packet.meta.sent_bytes += pack_frame_len(frame);
        packet.frames.push_back(std::move(frame));
        pend_frames.pop_front();
        assert(packet.meta.sent_bytes <= his_max_payload_size);
    }while(!pend_frames.empty() && sent_packets.size() < max_iov);
    Block blk(sent_packets.size() * his_max_payload_size);
    char* start = (char*)blk.data();
    //his_max_payload_size来自对端声明的transport参数，缓冲须堆分配
    Block frame_blk{his_max_payload_size};
    std::vector<iovec> iov;
    for(auto& packet: sent_packets) {
        if(packet.frames.empty()) {
            assert(packet.meta.pn == sent_packets.back().meta.pn);
            sent_packets.pop_back();
            break;
        }
        if(level == ssl_encryption_initial && !SSL_is_server(ssl)){
            bool hasCrypto = false;
            for(const auto& f: packet.frames) {
                if(f.type == QUIC_FRAME_CRYPTO){
                    hasCrypto = true;
                    break;
                }
            }
            size_t padding = his_max_payload_size - packet.meta.sent_bytes;
            if(hasCrypto && padding > 0){
                quic_chaos_protect(packet.frames, padding);
                LOGD(DQUIC, "chaos protect initial packet [%" PRIu64"], padding: %zd\n",
                     packet.meta.pn, padding);
            }
        }
        char* buffer = (char*)frame_blk.data();
        QuicCursor fc(buffer, his_max_payload_size);
        for(const auto& frame : packet.frames) {
            if(!fc.put_frame(frame)){
                LOGE("QUIC failed to pack frame");
                return {};
            }
        }
        size_t packet_len = envelop(level, packet.meta.pn, ack, buffer,
                                     his_max_payload_size - fc.length(),
                                     start, his_max_payload_size);
        if(packet_len == 0){
            LOGE("QUIC failed to pack packet");
            return {};
        }
        packet.meta.sent_time = getutime();
        //这里sent_bytes 是有可能和packet_len 不同的，因为envLen是按照max_datagram_len作为长度预估的，可能会更大
        packet.meta.sent_bytes = packet_len;
        assert(packet_len == packet.meta.sent_bytes);
        iov.push_back({start, packet_len});
        start += packet_len;
    }

    int ret = writem(iov.data(), iov.size());
    if (ret < 0) {
        int werr = errno;
        ret = 0;
        LOGE("QUIC writem failed: %s\n", strerror(werr));
        //同步路由错误不会产生EPOLLERR，必须在此上报，否则会落入拥塞重试死循环
        if(werr == ENETUNREACH || werr == ENETDOWN || werr == EHOSTUNREACH ||
           werr == EADDRNOTAVAIL || werr == ENETRESET)
        {
            onError(PROTOCOL_ERR, PATH_LOST_ERR);
        }
    }
    if((size_t)ret < iov.size()) {
        // 把没有发送成功的包的帧放回pend_frames头部，以便下次优先发送
        auto it = sent_packets.begin();
        std::advance(it, ret);
        auto pos = pend_frames.begin();
        for(auto p = it; p != sent_packets.end(); p++) {
            for(auto& frame: p->frames) {
                if(frame.type == QUIC_FRAME_PADDING) {
                    continue;
                }
                pos = pend_frames.insert(pos, std::move(frame));
                pos++;
            }
        }
        sent_packets.erase(it, sent_packets.end());
        LOGE("sent packet: %d/%zd, left frames: %zd, buffer: %zd/%zd\n",
            ret, iov.size(), pend_frames.size(), getWritableSize(), bufleft);
    } else {
        LOGD(DQUIC, "sent packet: %d/%zd, left frames: %zd, buffer: %zd\n",
            ret, iov.size(), pend_frames.size(), bufleft);
    }
    size_t sentlen = 0;
    for(int i = 0; i < ret; i++) {
        sentlen += iov[i].iov_len;
    }
    my_sent_data_total += sentlen;
    return sent_packets;
}

int QuicBase::add_handshake_data(SSL *ssl, OSSL_ENCRYPTION_LEVEL level,
                                 const uint8_t *data, size_t len) {
    QuicBase* rwer = (QuicBase*)SSL_get_app_data(ssl);
    quic_context* context = &rwer->contexts[level];

    quic_frame frame{QUIC_FRAME_CRYPTO};
    frame.crypto.buffer = new Buffer(len);
    memcpy(frame.crypto.buffer->mutable_data(), data, len);
    frame.crypto.offset = context->crypto_offset;
    frame.crypto.length = len;
    frame.crypto.buffer->truncate(len);
    rwer->qos->PushFrame(level, std::move(frame));
    context->crypto_offset += len;
    return 1;
}

int QuicBase::flush_flight(SSL *ssl){
    QuicBase* rwer = (QuicBase*)SSL_get_app_data(ssl);
    rwer->qos->sendPacket(true);
    return 1;
}

int QuicBase::send_alert(SSL *ssl, OSSL_ENCRYPTION_LEVEL level, uint8_t alert){
    QuicBase* rwer = (QuicBase*)SSL_get_app_data(ssl);
    if(rwer->isClosing){
        return 1;
    }
    quic_frame frame{QUIC_FRAME_CONNECTION_CLOSE};
    frame.close.error = 0x100 + alert;
    frame.close.frame_type = QUIC_FRAME_CRYPTO;

    LOGD(DQUIC, "[%d] cc ssl send_alert: %d\n", level, alert);
    rwer->qos->PushFrame(level, std::move(frame));
    rwer->qos->sendPacket();
    rwer->onError(PROTOCOL_ERR, QUIC_CRYPTO_ERROR);
    return 1;
}

static SSL_QUIC_METHOD quic_method{
#ifdef USE_BORINGSSL
    QuicBase::set_read_secret,
    QuicBase::set_write_secret,
#else
    QuicBase::set_encryption_secrets,
#endif
    QuicBase::add_handshake_data,
    QuicBase::flush_flight,
    QuicBase::send_alert,
};

void QuicBase::generateCid() {
    std::mt19937 rng(std::random_device{}());
    std::uniform_int_distribution<uint64_t> dis(0x1000000000, 0xFFFFFFFFFF);
    std::string hisid, myid;
    myid.resize(QUIC_CID_LEN + 1);
    snprintf(&myid[0], myid.size(), "sproxy0000%010" PRIx64, dis(rng));
    set32(&myid[6], getutime());
    myid.resize(QUIC_CID_LEN);

    hisid.resize(QUIC_CID_LEN + 1);
    snprintf(&hisid[0], hisid.size(), "sproxy0000%010" PRIx64, dis(rng));
    set32(&hisid[6], getutime());
    hisid.resize(QUIC_CID_LEN);

    myids.push_back(myid);
    hisids.push_back(hisid);
    histoken.emplace_back("");

    if(ctx) {
        //only client has init secret now.
        if(quic_generate_initial_key(1, hisid.data(), hisid.length(), &contexts[0].write_secret, chosen_version) ||
           quic_generate_initial_key(0, hisid.data(), hisid.length(), &contexts[0].read_secret, chosen_version))
        {
            LOGE("Quic generate initial key failed\n");
            return;
        }
        qos->KeyGot(ssl_encryption_initial);
        contexts[0].hasKey = true;
    }

    contexts[0].level = ssl_encryption_initial;
    contexts[1].level = ssl_encryption_early_data;
    contexts[2].level = ssl_encryption_handshake;
    contexts[3].level = ssl_encryption_application;
}

void QuicBase::generateNewConnectionId() {
    // Only server-side connections should generate new connection IDs
    if (ctx != nullptr) {
        LOGD(DQUIC, "Client connections don't generate connection IDs\n");
        return;
    }

    // Generate new connection ID for migration
    std::mt19937 rng(std::random_device{}());
    std::uniform_int_distribution<uint64_t> dis(0x1000000000, 0xFFFFFFFFFF);
    std::string new_cid;
    new_cid.resize(QUIC_CID_LEN + 1);
    snprintf(&new_cid[0], new_cid.size(), "sproxy0000%010" PRIx64, dis(rng));
    set32(&new_cid[6], getmtime());
    new_cid.resize(QUIC_CID_LEN);
    // Add to our connection ID list
    myids.push_back(new_cid);

    // Send NEW_CONNECTION_ID frame to peer
    quic_frame new_cid_frame{QUIC_FRAME_NEW_CONNECTION_ID};
    new_cid_frame.new_id.seq = myids.size() - 1;
    new_cid_frame.new_id.retired = 0;
    new_cid_frame.new_id.length = new_cid.length();
    // Allocate persistent copy of connection ID data
    char* cid_copy = new char[new_cid.length()];
    memcpy(cid_copy, new_cid.data(), new_cid.length());
    new_cid_frame.new_id.id = cid_copy;

    // Generate stateless reset token
    std::string token = sign_cid(new_cid);
    memcpy(new_cid_frame.new_id.token, token.data(), std::min(token.length(), (size_t)16));
    qos->PushFrame(ssl_encryption_application, std::move(new_cid_frame));

    LOGD(DQUIC, "Generated new connection ID for migration: %s\n",
         dumpHex(new_cid.c_str(), new_cid.size()).c_str());
    // Notify upper layer about connection ID change (this will update server mapping)
    onCidChange(new_cid, false);
}


size_t QuicBase::generateParams(char data[QUIC_INITIAL_LIMIT]) {
    //参数总量(含20+20字节cid与16字节token)远小于1200，游标空间检查仅作兜底
    QuicCursor c(data, QUIC_INITIAL_LIMIT);
    c.variable_encode(quic_initial_source_connection_id);
    c.variable_encode(myids[0].length());
    c.write_data(myids[0].data(), myids[0].length());
    if(!originDcid.empty()) {
        c.variable_encode(quic_original_destination_connection_id);
        c.variable_encode(originDcid.length());
        c.write_data(originDcid.data(), originDcid.length());
    }
    c.variable_encode(quic_max_idle_timeout);
    c.variable_encode(variable_encode_len(max_idle_timeout));
    c.variable_encode(max_idle_timeout);
    c.variable_encode(quic_max_udp_payload_size);
    c.variable_encode(variable_encode_len(my_max_payload_size));
    c.variable_encode(my_max_payload_size);
    c.variable_encode(quic_initial_max_streams_bidi);
    c.variable_encode(variable_encode_len(my_max_streams_bidi));
    c.variable_encode(my_max_streams_bidi);
    c.variable_encode(quic_initial_max_streams_uni);
    c.variable_encode(variable_encode_len(my_max_streams_uni));
    c.variable_encode(my_max_streams_uni);
    c.variable_encode(quic_initial_max_data);
    c.variable_encode(variable_encode_len(my_max_data));
    c.variable_encode(my_max_data);
    c.variable_encode(quic_initial_max_stream_data_bidi_local);
    c.variable_encode(variable_encode_len(my_max_stream_data_bidi_local));
    c.variable_encode(my_max_stream_data_bidi_local);
    c.variable_encode(quic_initial_max_stream_data_bidi_remote);
    c.variable_encode(variable_encode_len(my_max_stream_data_bidi_remote));
    c.variable_encode(my_max_stream_data_bidi_remote);
    c.variable_encode(quic_initial_max_stream_data_uni);
    c.variable_encode(variable_encode_len(my_max_stream_data_uni));
    c.variable_encode(my_max_stream_data_uni);

    // Add version information parameter (RFC 9368)
    c.variable_encode(quic_version_information);
    c.variable_encode(12); // Length: 4 bytes chosen + 4 bytes v1 + 4 bytes v2
    // Chosen version
    set32(c.mutable_data(), chosen_version);
    c.advance(4);
    // Supported versions
    set32(c.mutable_data(), QUIC_VERSION_1);
    c.advance(4);
    set32(c.mutable_data(), QUIC_VERSION_2);
    c.advance(4);

    // Add max_datagram_frame_size parameter (RFC 9221)
    c.variable_encode(quic_max_datagram_frame_size);
    c.variable_encode(variable_encode_len(my_max_datagram_frame_size));
    c.variable_encode(my_max_datagram_frame_size);

    if(ctx != nullptr) {
        return QUIC_INITIAL_LIMIT - c.length();
    }
    c.variable_encode(quic_disable_active_migration);
    c.variable_encode(0);

    std::string token = sign_cid(myids[0]);
    if(!token.empty()){
        c.variable_encode(quic_stateless_reset_token);
        c.variable_encode(token.size());
        c.write_data(token.data(), token.size());
    }
    return QUIC_INITIAL_LIMIT - c.length();
}

void QuicBase::getParams(const uint8_t* data, size_t len) {
    QuicCursor c(data, len);
    while(c.length()){
        auto name = c.variable_decode();
        if(!name){
            LOGE("quic param truncated at name, remain: %zd\n", c.length());
            return;
        }
        auto size = c.variable_decode();
        if(!size){
            LOGE("quic param truncated at length, remain: %zd\n", c.length());
            return;
        }
        if(size.value() > c.length()){
            LOGE("quic param truncated: name: %" PRIu64", size: %" PRIu64", remain: %zd\n",
                 name.value(), size.value(), c.length());
            return;
        }
        const uint8_t* val = c.data();
        c.advance(size.value());
        //数值型参数的值本身是varint：限定在参数声明的长度内解码，
        //varint越出声明长度(畸形参数)时忽略该参数
        auto decode_value = [&]() -> std::optional<uint64_t> {
            QuicCursor vc(val, size.value());
            return vc.variable_decode();
        };
        switch(name.value()){
        case quic_original_destination_connection_id:
            LOGD(DQUIC, "get original dcid: %s\n", dumpHex(val, size.value()).c_str());
            break;
        case quic_max_idle_timeout:
            if(auto value = decode_value()){
                LOGD(DQUIC, "get max idle timeout: %" PRIu64 "\n", value.value());
                if(value < max_idle_timeout && value > 0){
                    max_idle_timeout = value.value();
                }
            }
            break;
        case quic_stateless_reset_token:
            if(size.value() == QUIC_TOKEN_LEN) {
                LOGD(DQUIC, "get token: %s\n", dumpHex(val, size.value()).c_str());
                histoken[0] = std::string((char*)val, QUIC_TOKEN_LEN);
            }else{
                LOGE("ignore malformed stateless reset token: %zd\n", (size_t)size.value());
            }
            break;
        case quic_max_udp_payload_size:
            if(auto value = decode_value()){
                LOGD(DQUIC, "get max payload size: %" PRIu64 "\n", value.value());
                if(value > 1200){
                    //RFC 9000 上限65527，防放大分配
                    his_max_payload_size = std::min(value.value(), (uint64_t)65527);
                }
            }
            break;
        case quic_initial_max_data:
            if(auto value = decode_value()){
                LOGD(DQUIC, "get max data: %" PRIu64 "\n", value.value());
                if(value > his_max_data){
                    his_max_data = value.value();
                }
            }
            break;
        case quic_initial_max_stream_data_bidi_local:
            if(auto value = decode_value()){
                LOGD(DQUIC, "get max stream data bidi local: %" PRIu64 "\n", value.value());
                if(value > his_max_stream_data_bidi_local){
                    his_max_stream_data_bidi_local = value.value();
                }
            }
            break;
        case quic_initial_max_stream_data_bidi_remote:
            if(auto value = decode_value()){
                LOGD(DQUIC, "get max stream data bidi remote: %" PRIu64 "\n", value.value());
                if(value > his_max_stream_data_bidi_remote){
                    his_max_stream_data_bidi_remote = value.value();
                }
            }
            break;
        case quic_initial_max_stream_data_uni:
            if(auto value = decode_value()){
                LOGD(DQUIC, "get max stream data uni: %" PRIu64 "\n", value.value());
                if(value > his_max_stream_data_uni){
                    his_max_stream_data_uni = value.value();
                }
            }
            break;
        case quic_initial_max_streams_bidi:
            if(auto value = decode_value()){
                LOGD(DQUIC, "get max streams bidi: %" PRIu64 "\n", value.value());
                if(value > his_max_streams_bidi) {
                    his_max_streams_bidi = value.value();
                }
            }
            break;
        case quic_initial_max_streams_uni:
            if(auto value = decode_value()){
                LOGD(DQUIC, "get max streams uni: %" PRIu64 "\n", value.value());
                if(value > his_max_streams_uni) {
                    his_max_streams_uni = value.value();
                }
            }
            break;
        case quic_ack_delay_exponent:
            if(auto value = decode_value()){
                LOGD(DQUIC, "get ack delay exponent: %" PRIu64 "\n", value.value());
                qos->SetAckDelayExponent(value.value());
            }
            break;
        case quic_max_ack_delay:
            if(auto value = decode_value()){
                his_max_ack_delay = value.value();
                LOGD(DQUIC, "get max ack delay: %" PRIu64 "\n", his_max_ack_delay);
            }
            break;
        case quic_version_information:{
            if(size.value() < 4 || size.value() % 4 != 0){
                LOGE("malformed version_information size: %" PRIu64 "\n", size.value());
                break;
            }
            chosen_version = get32(val);
            LOGD(DQUIC, "chosen version: %x\n", chosen_version);
            for(size_t off = 4; off < size.value(); off += 4){
                LOGD(DQUIC, "available version: %x\n", get32(val + off));
            }
            break;
        }
        case quic_max_datagram_frame_size:
            if(auto value = decode_value()){
                LOGD(DQUIC, "get max datagram frame size: %" PRIu64 "\n", value.value());
                his_max_datagram_frame_size = value.value();
            }
            break;
        case quic_disable_active_migration:
        case quic_preferred_address:
        case quic_active_connection_id_limit:
        case quic_initial_source_connection_id:
        case quic_retry_source_connection_id:
        case quic_grease_quic_bit:
            LOG("unimplemented quic param: %" PRIu64"\n", name.value());
            break;
        default:
            if((name.value() - 27) % 31 != 0) {
                LOG("unknown quic param: %" PRIu64"\n", name.value());
            }
            break;
        }
    }
}

QuicBase::QuicBase(const char* hostname):
        qos(createQos(
            false,  // isServer = false
            [this] (auto&& v1, auto&& v2, auto&& v3, auto&& v4, auto&& v5) {
                return this->send(v1, v2, v3, v4, v5);
            },
            [this] (auto&& v1, auto&& v2) {
                resendFrames(v1, std::move(v2));
            }))
{
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == nullptr) {
        LOGF("SSL_CTX_new: %s\n", ERR_error_string(ERR_get_error(), nullptr));
    }
    SSL_CTX_set_keylog_callback(ctx, keylog_write_line);

    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    if(SSL_CTX_set_ciphersuites(ctx, QUIC_CIPHERS) != 1) {
        LOGF("SSL_CTX_set_ciphersuites: %s [%s]\n", ERR_error_string(ERR_get_error(), nullptr), QUIC_CIPHERS);
    }

    if(SSL_CTX_set1_groups_list(ctx, QUIC_GROUPS) != 1) {
        LOGF("SSL_CTX_set1_groups_list failed\n");
    }

    SSL_CTX_set_quic_method(ctx, &quic_method);
#if __ANDROID__
    if (SSL_CTX_load_verify_locations(ctx, (getExternalFilesDir() + CABUNDLE).c_str(), "/etc/security/cacerts/") != 1)
#else
    if (SSL_CTX_load_verify_locations(ctx, CABUNDLE, "/etc/ssl/certs/") != 1)
#endif
        LOGE("SSL_CTX_load_verify_locations: %s\n", ERR_error_string(ERR_get_error(), nullptr));

    if (SSL_CTX_set_default_verify_paths(ctx) != 1)
        LOGE("SSL_CTX_set_default_verify_paths: %s\n", ERR_error_string(ERR_get_error(), nullptr));

    ssl = SSL_new(ctx);
    if(ssl == nullptr){
        LOGF("SSL_new: %s\n", ERR_error_string(ERR_get_error(), nullptr));
    }
    SSL_set_app_data(ssl, this);
    SSL_set_connect_state(ssl);
    SSL_set_tlsext_host_name(ssl, hostname);

    // Convert config version to QUIC magic version numbers BEFORE generating CID
    if(opt.quic_version == 2) {
        chosen_version = QUIC_VERSION_2;  // 0x6b3343cf
    } else {
        chosen_version = QUIC_VERSION_1;  // Default to v1
    }
    generateCid();
    nextLocalBiId   = 0;
    nextRemoteBiId  = 1;
    nextLocalUbiId  = 2;
    nextRemoteUbiId = 3;
    walkHandler = [this](auto&& v1, auto&& v2) { return handlePacket(v1, v2); };
}

QuicBase::QuicBase(SSL_CTX *ctx):
        qos(createQos(
            true,   // isServer = true
            [this](auto&& v1, auto&& v2, auto&& v3, auto&& v4, auto&& v5){
                return this->send(v1, v2, v3, v4, v5);
            },
            [this] (auto&& v1, auto&& v2) {
                resendFrames(v1, std::move(v2));
            }))
{
    ssl = SSL_new(ctx);
    SSL_set_quic_method(ssl, &quic_method);
    if(ssl == nullptr){
        LOGF("SSL_new: %s\n", ERR_error_string(ERR_get_error(), nullptr));
    }
    SSL_set_app_data(ssl, this);
    SSL_set_accept_state(ssl);
    sslStats = SslStats::SslAccepting;

    generateCid();
    nextRemoteBiId  = 0;
    nextLocalBiId   = 1;
    nextRemoteUbiId = 2;
    nextLocalUbiId  = 3;
    walkHandler = [this](auto&& v1, auto&& v2) { return handlePacket(v1, v2);};
}

QuicBase::~QuicBase(){
    SSL_free(ssl);
    if(ctx){
        SSL_CTX_free(ctx);
    }
    for(auto& context: contexts){
        quic_secret_release(&context.read_secret);
        quic_secret_release(&context.write_secret);
    }
}

int QuicBase::doSslConnect(const char* hostname) {
    sslStats = SslStats::SslConnecting;
#ifdef HAVE_ECH
    snprintf(ech_hostname, sizeof(ech_hostname), "%s", hostname);
#endif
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

    char quic_params[QUIC_INITIAL_LIMIT];
    SSL_set_quic_transport_params(ssl, (const uint8_t*)quic_params, generateParams(quic_params));
    ssl_get_error(ssl, SSL_do_handshake(ssl));
    if (errno != EAGAIN) {
        int error = errno;
        LOGE("(%s): quic connect error:%s\n", hostname, strerror(error));
        onError(SSL_SHAKEHAND_ERR, error);
        return -1;
    }
    return 0;
}

//构造CONNECTION_CLOSE帧：无reason
static quic_frame make_close_frame(uint64_t error, uint64_t frame_type){
    quic_frame frame{QUIC_FRAME_CONNECTION_CLOSE};
    frame.close.error = error;
    frame.close.frame_type = frame_type;
    return frame;
}

QuicBase::FrameResult QuicBase::handleCryptoFrame(quic_context* context, const quic_crypto* crypto){
    //RFC 9000 §7.5: 限制CRYPTO重排缓冲的大小，防止恶意offset触发大内存分配
    if(crypto->offset + crypto->length > context->crypto_rb.Offset() + QUIC_CRYPTO_MAX_LEN) {
        LOGE("(%s): quic crypto frame offset %" PRIu64 " exceed limit %d\n",
             dumpHex(hisids[hisid_idx].data(), hisids[hisid_idx].length()).c_str(), crypto->offset, QUIC_CRYPTO_MAX_LEN);
        onError(PROTOCOL_ERR, QUIC_CRYPTO_BUFFER_EXCEEDED);
        qos->PushFrame(context->level, make_close_frame(QUIC_CRYPTO_BUFFER_EXCEEDED, QUIC_FRAME_CRYPTO));
        return FrameResult::error;
    }
    context->crypto_rb.put_at(crypto->offset, crypto->buffer->data(), crypto->length);
    auto bb = context->crypto_rb.get();
    if(bb.len == 0) {
        LOGD(DQUIC, "skip unordered crypto frame [%" PRIu64" vs %zd]\n", crypto->offset, context->crypto_rb.Offset());
        return FrameResult::ok;
    }
    SSL_provide_quic_data(ssl, context->level, (const uint8_t*)bb.data(), bb.len);
    context->crypto_rb.consume(bb.len);
    if(context->level == ssl_encryption_application){
        if(ssl_get_error(ssl, SSL_process_quic_post_handshake(ssl)) != 1){
            int error = errno;
            LOGE("(%s): quic process post handshake error:%s\n",
                 dumpHex(hisids[hisid_idx].data(), hisids[hisid_idx].length()).c_str(), strerror(error));
            onError(PROTOCOL_ERR, error);
            return FrameResult::error;
        }
    }else {
        int hsret = SSL_do_handshake(ssl);
#ifdef HAVE_ECH
        //必须在ssl_get_error之前peek(它会清空错误队列)；ECH被拒要等服务端
        //flight到达此处才浮现，doSslConnect首次调用只产出ClientHello不会触发
        bool ech_rejected = hsret <= 0 && ERR_GET_REASON(ERR_peek_error()) == SSL_R_ECH_REJECTED;
#endif
        //transport params要等本轮SSL_do_handshake消费掉EE/CH后才可见，只能每轮调用后取
        size_t olen = 0;
        const uint8_t* buff = nullptr;
        if(!hasParam && (SSL_get_peer_quic_transport_params(ssl, &buff, &olen), olen > 0)){
            getParams(buff, olen);
            if(chosen_version != QUIC_VERSION_1 && chosen_version != QUIC_VERSION_2) {
                return FrameResult::error;
            }
            hasParam = true;
        }
        if(ssl_get_error(ssl, hsret) == 1){
            LOGD(DQUIC, "SSL_do_handshake succeed\n");
#ifdef HAVE_ECH
            if(SSL_ech_accepted(ssl)) {
                LOGD(DQUIC, "ech accepted\n");
            }
#endif
            his_max_ack_delay = his_max_ack_delay?:25;
            qos->SetMaxAckDelay(his_max_ack_delay);
            if(ctx == nullptr){
                //send handshake done frame to client
                qos->PushFrame(ssl_encryption_application, quic_frame{QUIC_FRAME_HANDSHAKE_DONE});
                dropkey(ssl_encryption_handshake);
            }else{
                //discard token from retry packet.
                initToken.clear();
            }
            sslStats = SslStats::Established;
            onConnected();
        }else if(errno != EAGAIN){
            int error = errno;
#ifdef HAVE_ECH
            if(ech_rejected) {
                //服务端无法解密ech(通常是DNS里的配置已轮换)，取retry configs更新缓存供下次连接使用
                const uint8_t* retry_configs = nullptr;
                size_t retry_configs_len = 0;
                SSL_get0_ech_retry_configs(ssl, &retry_configs, &retry_configs_len);
                update_ech_cache(ech_hostname, retry_configs, retry_configs_len);
                LOGE("(%s): ech rejected by server, %s\n", ech_hostname,
                     retry_configs_len ? "retry configs cached" : "server rolled back ech support");
            }
#endif
            LOGE("(%s): ssl connect error:%s\n",
                    dumpHex(hisids[hisid_idx].data(), hisids[hisid_idx].length()).c_str(), strerror(error));
            onError(SSL_SHAKEHAND_ERR, error);
            return FrameResult::error;
        }
    }
    return FrameResult::ok;
}

bool QuicBase::isLocal(uint64_t id) {
    return (ctx == nullptr) == ((id&0x01) == 0x01);
}

bool QuicBase::isBidirect(uint64_t id) {
    return (id&0x02) == 0;
}

QuicBase::iterator QuicBase::openStream(uint64_t id) {
    if(streammap.count(id)){
        return streammap.find(id);
    }
    if(isLocal(id)){
        // this is a closed id
        return streammap.end();
    }
    if(isBidirect(id) ? id/4 > my_max_streams_bidi : id/4 > my_max_streams_uni){
        //与handleStreamFrame的流数上限一致，防止按id逐个填充streammap耗尽内存
        return streammap.end();
    }
    if(isBidirect(id)){
        // Bidirectional
        for(auto i = nextRemoteBiId; i <= id; i += 4){
            QuicStreamStatus stat{};
            stat.my_max_data = my_max_stream_data_bidi_remote;
            stat.his_max_data = his_max_stream_data_bidi_local;
            streammap.emplace(i, std::move(stat));
        }
        if(id >= nextRemoteBiId){
            nextRemoteBiId = id + 4;
        }
    }else{
        // Unidirectional
        for(auto i = nextRemoteUbiId; i <= id; i += 4){
            QuicStreamStatus stat{};
            stat.my_max_data = my_max_stream_data_uni;
            stat.his_max_data = 0;
            streammap.emplace(i, std::move(stat));
        }
        if(id >= nextRemoteUbiId){
            nextRemoteUbiId = id + 4;
        }
    }
    return streammap.find(id);
}

void QuicBase::cleanStream(uint64_t id) {
    assert(idle(id));
    LOGD(DQUIC, "clean idle stream: %" PRIu64"\n", id);
    bool freed_fullq = false;
    for(auto i = fullq.begin(); i != fullq.end(); ){
        if(i->stream.id != id) {
            i++;
            continue;
        }
        LOGD(DQUIC, "discard data: %" PRIu64" - %" PRIu64"\n",
             i->stream.offset, i->stream.offset + i->stream.length);
        my_sent_data -= i->stream.length;
        fullq_bytes -= i->stream.length;
        freed_fullq = true;
        i = fullq.erase(i);
    }
    if(streammap.count(id)){
        auto& status = streammap[id];
        auto unordered = status.rb.length() - status.rb.continuous_length();
        my_received_data += unordered;
        rblen -= status.rb.continuous_length();
        streammap.erase(id);
        if(!isLocal(id)){
            //远端流释放，计入可补充的流号额度
            if(isBidirect(id)) {
                remote_bi_released++;
            }else{
                remote_ubi_released++;
            }
        }
    }
    if(freed_fullq) {
        wakeStreams();
    }
}


QuicBase::FrameResult QuicBase::handleStreamFrame(uint64_t type, const quic_stream *stream) {
    auto id = stream->id;
    if(isBidirect(id) ? id/4 > my_max_streams_bidi : id/4 > my_max_streams_uni) {
        onError(PROTOCOL_ERR, QUIC_STREAM_LIMIT_ERROR);
        qos->PushFrame(ssl_encryption_application, make_close_frame(QUIC_STREAM_LIMIT_ERROR, type));
        return FrameResult::error;
    }
    auto itr = openStream(id);
    if(itr == streammap.end()){
        //it is a retransmissions pkg
        return FrameResult::ok;
    }
    if (isBidirect(id)) {
        my_received_max_bidistream_id = std::max(my_received_max_bidistream_id, id);
    } else {
        my_received_max_unistream_id = std::max(my_received_max_unistream_id, id);
    }
    auto& status = itr->second;
    if(status.flags & STREAM_FLAG_RESET_RECVD){
        // discard all data after reset
        return FrameResult::ok;
    }
    uint64_t his_offset = stream->offset + stream->length;
    if(status.finSize && his_offset > status.finSize) {
        onError(PROTOCOL_ERR, QUIC_FINAL_SIZE_ERROR);
        qos->PushFrame(ssl_encryption_application, make_close_frame(QUIC_FINAL_SIZE_ERROR, type));
        return FrameResult::error;
    }
    if(his_offset > status.my_max_data) {
        onError(PROTOCOL_ERR, QUIC_FLOW_CONTROL_ERROR);
        qos->PushFrame(ssl_encryption_application, make_close_frame(QUIC_FLOW_CONTROL_ERROR, type));
        return FrameResult::error;
    }
    if(type & QUIC_FRAME_STREAM_FIN_F){
        status.flags |= STREAM_FLAG_FIN_RECVD;
        status.finSize = his_offset;
    }

    if(his_offset > status.his_offset) {
        status.his_offset = his_offset;
    }
    auto origin_size = status.rb.continuous_length();
    if(status.rb.put_at(stream->offset, stream->buffer->data(), stream->length) < 0){
        onError(PROTOCOL_ERR, QUIC_FLOW_CONTROL_ERROR);
        qos->PushFrame(ssl_encryption_application, make_close_frame(QUIC_FLOW_CONTROL_ERROR, type));
        return FrameResult::error;
    }
    auto len = status.rb.continuous_length() - origin_size;
    if(len == 0 && stream->length != 0) {
        LOGD(DQUIC, "received unordered data [%" PRIu64"] <%zd-%zd> <%zd/%" PRIu64">\n",
            id, status.rb.get_ranges()[0].start, status.rb.get_ranges()[0].end,
            status.rb.get_ranges().back().end, status.my_max_data);
    }else {
        rblen += len;
        my_received_data += len;
        LOGD(DQUIC, "received data [%" PRIu64"] <%zd/%" PRIu64"> <%" PRIu64"/%" PRIu64">%s\n",
            id, status.rb.get_ranges().back().end, status.my_max_data, my_received_data, my_max_data,
            (type & QUIC_FRAME_STREAM_FIN_F)?" EOF":"");
    }

    //这里不调用consume的原因是我们希望把数据合并后一起上送，减少调用次数
    return FrameResult::ok;
}

QuicBase::FrameResult QuicBase::handleResetFrame(const quic_reset *stream) {
    auto id = stream->id;
    auto itr = openStream(id);
    if(itr == streammap.end()){
        //it is a retransmissions/unordered pkg
        return FrameResult::ok;
    }
    auto& status = itr->second;
    uint64_t want = status.rb.Offset() + status.rb.continuous_length();

    if((status.flags & STREAM_FLAG_FIN_RECVD) && want == stream->fsize){
        LOGD(DQUIC, "ignored reset [%" PRIu64"]: after fin\n", id);
        return FrameResult::ok;
    }
    if(status.flags & STREAM_FLAG_RESET_RECVD) {
        //duplicate reset, may be retransmissions
        return FrameResult::ok;
    }

    if(want > stream->fsize){
        onError(PROTOCOL_ERR, QUIC_FINAL_SIZE_ERROR);
        qos->PushFrame(ssl_encryption_application, make_close_frame(QUIC_FINAL_SIZE_ERROR, QUIC_FRAME_RESET_STREAM));
        return FrameResult::error;
    }

    status.flags |= STREAM_FLAG_FIN_RECVD | STREAM_FLAG_RESET_RECVD;
    status.finSize = stream->fsize;
    my_received_data += status.finSize - want;

    if((status.flags & STREAM_FLAG_RESET_DELIVERED) == 0) {
        LOGD(DQUIC, "reset stream for %" PRIu64"\n", id);
        onReset(id, stream->error);
        status.flags |= STREAM_FLAG_RESET_DELIVERED;
        rblen -= status.rb.continuous_length();
        status.rb.consume(status.rb.length());
    }
    return FrameResult::ok;
}

QuicBase::FrameResult QuicBase::handleHandshakeFrames(quic_context *context, const quic_frame& frame) {
    //CRYPTO, ACK frames, or both. PING, PADDING, and CONNECTION_CLOSE frames
    switch (frame.type) {
    case QUIC_FRAME_PADDING:
    case QUIC_FRAME_PING:
    case QUIC_FRAME_ACK:
    case QUIC_FRAME_ACK_ECN:
        return FrameResult::ok;
    case QUIC_FRAME_CRYPTO:
        return handleCryptoFrame(context, &frame.crypto);
    case QUIC_FRAME_CONNECTION_CLOSE:
        qos->DrainAll();
        isClosing = true;
        onError(SSL_SHAKEHAND_ERR, (int) frame.close.error);
        return FrameResult::error;
    default:
        onError(SSL_SHAKEHAND_ERR, QUIC_PROTOCOL_VIOLATION);
        qos->PushFrame(context->level, make_close_frame(QUIC_PROTOCOL_VIOLATION, 0));
        return FrameResult::error;
    }
}

int QuicBase::handleHandshakePacket(const quic_pkt_header* header, std::deque<quic_frame>& frames) {
    if(header->type == QUIC_PACKET_INITIAL){
        hisids[0] = header->scid;
    }else{
        assert(header->type == QUIC_PACKET_HANDSHAKE);
        dropkey(ssl_encryption_initial);
    }
    auto context = getContext(header->type);
    while(!frames.empty()){
        auto frame = std::move(frames.front());
        frames.pop_front();
        qos->handleFrame(context->level, header->pn, frame);
        if(handleHandshakeFrames(context, frame) == FrameResult::error){
            return 1;
        }
    }
    return 0;
}

int QuicBase::handleRetryPacket(const quic_pkt_header* header){
    LOGD(DQUIC, "> [R] retry packet, token len: %zd\n", header->token.length());
    if(!initToken.empty()){
        //A client MUST accept and process at most one Retry packet for each connection attempt.
        //After the client has received and processed an Initial or Retry packet from the server,
        // it MUST discard any subsequent Retry packets that it receives.
        LOGD(DQUIC, "discard no first retry packet\n");
        return 0;
    }
    initToken = header->token;
    hisids[0] = header->scid;
    auto& context = contexts[0];
    quic_generate_initial_key(1, hisids[0].data(), hisids[0].length(), &context.write_secret, chosen_version);
    quic_generate_initial_key(0, hisids[0].data(), hisids[0].length(), &context.read_secret, chosen_version);
    qos->HandleRetry();
    return 0;
}

bool QuicBase::expandStreams(uint64_t bidi, uint64_t uni) {
    bool expanded = false;
    if (bidi > 0 && bidi - my_received_max_bidistream_id / 4 <= QUIC_MAX_STREAMS) {
        //只按已释放的流数补充流号额度，保证同时打开的远端流数不超过QUIC_MAX_STREAMS
        uint64_t target = QUIC_MAX_STREAMS + remote_bi_released;
        if(target > my_max_streams_bidi) {
            my_max_streams_bidi = target;
            quic_frame rframe{QUIC_FRAME_MAX_STREAMS_BI};
            rframe.extra = my_max_streams_bidi;
            qos->PushFrame(ssl_encryption_application, std::move(rframe));
        }
        expanded = true;
    }
    if (uni > 0 && uni - my_received_max_unistream_id / 4 <= QUIC_MAX_STREAMS) {
        uint64_t target = QUIC_MAX_STREAMS + remote_ubi_released;
        if(target > my_max_streams_uni) {
            my_max_streams_uni = target;
            quic_frame rframe{QUIC_FRAME_MAX_STREAMS_UBI};
            rframe.extra = my_max_streams_uni;
            qos->PushFrame(ssl_encryption_application, std::move(rframe));
        }
        expanded = true;
    }
    return expanded;
}

QuicBase::FrameResult QuicBase::handleFrames(quic_context *context, quic_frame& frame) {
    switch (frame.type) {
    case QUIC_FRAME_CRYPTO:
        return handleCryptoFrame(context, &frame.crypto);
    case QUIC_FRAME_PADDING:
    case QUIC_FRAME_PING:
    case QUIC_FRAME_ACK:
    case QUIC_FRAME_ACK_ECN:
        return FrameResult::ok;
    case QUIC_FRAME_HANDSHAKE_DONE:
        dropkey(ssl_encryption_handshake);
        return FrameResult::ok;
    case QUIC_FRAME_MAX_DATA:
        if(frame.extra <= his_max_data) {
            return FrameResult::ok;
        }
        his_max_data = frame.extra;
        wakeStreams();
        return FrameResult::ok;
    case QUIC_FRAME_DATA_BLOCKED: {
        auto recv_max_data = frame.extra;
        if(recv_max_data - my_received_data <= 50 *1024 *1024){
            my_max_data = my_received_data + 50 *1024 *1024;
            quic_frame rframe{QUIC_FRAME_MAX_DATA};
            rframe.extra = my_max_data;
            qos->PushFrame(ssl_encryption_application, std::move(rframe));
        } else {
            LOGD(DQUIC, "No space to expand data size: %zd vs %zd %zd\n",
                 (size_t)recv_max_data, (size_t)my_max_data, (size_t)my_received_data);
        }
        return FrameResult::ok;
    }
    case QUIC_FRAME_STREAMS_BLOCKED_BI: {
        auto recv_max_streams_bidi = frame.extra;
        if (!expandStreams(recv_max_streams_bidi, 0)) {
            LOGD(DQUIC, "No space to expand bidi-streams: %zd vs %zd %zd\n",
                 (size_t)recv_max_streams_bidi, (size_t)my_max_streams_bidi, (size_t)my_received_max_bidistream_id/4);
        }
        return FrameResult::ok;
    }
    case QUIC_FRAME_STREAMS_BLOCKED_UBI: {
        auto recv_max_streams_uni = frame.extra;
        if (!expandStreams(0, recv_max_streams_uni)) {
            LOGD(DQUIC, "No space to expand uni-streams: %zd vs %zd %zd\n",
                 (size_t)recv_max_streams_uni, (size_t)my_max_streams_uni, (size_t)my_received_max_unistream_id/4);
        }
        return FrameResult::ok;
    }
    case QUIC_FRAME_MAX_STREAMS_BI:
        if(frame.extra > his_max_streams_bidi){
            his_max_streams_bidi = frame.extra;
        }
        return FrameResult::ok;
    case QUIC_FRAME_MAX_STREAMS_UBI:
        if(frame.extra > his_max_streams_uni){
            his_max_streams_uni = frame.extra;
        }
        return FrameResult::ok;
    case QUIC_FRAME_STOP_SENDING: {
        auto itr = openStream(frame.stop.id);
        if(itr == streammap.end()){
            return FrameResult::ok;
        }
        auto& status = itr->second;
        if((status.flags & STREAM_FLAG_FIN_SENT) == 0){
            status.flags |= STREAM_FLAG_FIN_SENT;
            quic_frame reset{QUIC_FRAME_RESET_STREAM};
            reset.reset.id = frame.stop.id;
            reset.reset.fsize = status.my_offset;
            reset.reset.error = frame.stop.error;
            qos->PushFrame(ssl_encryption_application, std::move(reset));
        }
        if((status.flags & STREAM_FLAG_RESET_DELIVERED) == 0){
            status.flags |= STREAM_FLAG_RESET_DELIVERED;
            onReset(frame.stop.id, frame.stop.error);
            rblen -= status.rb.continuous_length();
            status.rb.consume(status.rb.length());
        }
        return FrameResult::ok;
    }
    case QUIC_FRAME_MAX_STREAM_DATA: {
        auto itr = openStream(frame.max_stream_data.id);
        if (itr == streammap.end()) {
            LOGD(DQUIC, "ignore not opened stream data\n");
            return FrameResult::ok;
        }
        auto new_max_data = frame.max_stream_data.max;
        auto& status = itr->second;
        if (new_max_data <= status.his_max_data) {
            return FrameResult::ok;
        }
        for(auto i = fullq.begin(); i != fullq.end(); ){
            assert(i->type >= QUIC_FRAME_STREAM_START_ID && i->type <= QUIC_FRAME_STREAM_END_ID);
            if(i->stream.id != itr->first){
                i++;
                continue;
            }
            if(i->stream.offset + i->stream.length > new_max_data) {
                break;
            }
            bool fin = i->type & QUIC_FRAME_STREAM_FIN_F;
            fullq_bytes -= i->stream.length;
            qos->PushFrame(ssl_encryption_application, std::move(*i));
            if(fin) {
                status.flags |= STREAM_FLAG_FIN_SENT;
            }
            i = fullq.erase(i);
        }
        status.his_max_data = new_max_data;
        if(new_max_data >= status.my_offset) {
            //这里如果max_data大于offset的话，那么fullq里面就应该不存在这个流的包了
            if(idle(itr->first)){
                cleanStream(itr->first);
            }else{
                onWrite(itr->first);
            }
        }
        return FrameResult::ok;
    }
    case QUIC_FRAME_STREAM_DATA_BLOCKED:{
        auto itr = openStream(frame.stream_data_blocked.id);
        if (itr == streammap.end()) {
            LOGD(DQUIC, "ignore not opened stream data\n");
            return FrameResult::ok;
        }
        auto &rb = itr->second.rb;
        auto my_max_data = rb.Offset() + MAX_BUF_LEN;
        auto recv_max_data = frame.max_stream_data.max;
        if(my_max_data > recv_max_data) {
            itr->second.my_max_data = my_max_data;
            quic_frame rframe{QUIC_FRAME_MAX_STREAM_DATA};
            rframe.max_stream_data.id = itr->first;
            rframe.max_stream_data.max = my_max_data;
            qos->PushFrame(ssl_encryption_application, std::move(rframe));
            itr->second.flags &= ~STREAM_FLAG_BLOCKED;
        } else {
            itr->second.flags |= STREAM_FLAG_BLOCKED;
            LOGD(DQUIC, "No space to expand stream [%d]: %zd vs %zd vs %zd\n", (int)frame.max_stream_data.id,
                 (size_t)recv_max_data, (size_t)my_max_data, (size_t)itr->second.my_max_data);
        }
        return FrameResult::ok;
    }
    case QUIC_FRAME_RESET_STREAM:
        return handleResetFrame(&frame.reset);
    case QUIC_FRAME_CONNECTION_CLOSE:
    case QUIC_FRAME_CONNECTION_CLOSE_APP:
        qos->DrainAll();
        isClosing = true;
        onError(PROTOCOL_ERR, (int) frame.close.error);
        return FrameResult::error;
    case QUIC_FRAME_NEW_TOKEN:
        if(ctx == nullptr){
            LOGE("Get new token from client\n");
            onError(PROTOCOL_ERR, QUIC_PROTOCOL_VIOLATION);
            return FrameResult::error;
        }else {
            initToken = frame.new_token.token;
            return FrameResult::ok;
        }
    case QUIC_FRAME_NEW_CONNECTION_ID:
        if(frame.new_id.retired > frame.new_id.seq){
            onError(PROTOCOL_ERR, QUIC_FRAME_ENCODING_ERROR);
            return FrameResult::error;
        }
        if(frame.new_id.seq >= QUIC_MAX_CONNECTION_IDS){
            onError(PROTOCOL_ERR, QUIC_CONNECTION_ID_LIMIT_ERROR);
            return FrameResult::error;
        }
        //RFC 9000 §19.15: CIDs longer than 20 bytes are a framing error.
        //oversized CIDs also break envelopLen()'s size estimation on send
        if(frame.new_id.length > QUIC_CID_LEN){
            onError(PROTOCOL_ERR, QUIC_FRAME_ENCODING_ERROR);
            return FrameResult::error;
        }
        hisids.resize(frame.new_id.seq + 1);
        histoken.resize(frame.new_id.seq + 1);
        hisids[frame.new_id.seq] = std::string(frame.new_id.id, frame.new_id.length);
        histoken[frame.new_id.seq] = std::string(frame.new_id.token, QUIC_TOKEN_LEN);
        for(auto i = hisid_idx; i < frame.new_id.retired; i++){
            quic_frame rframe{QUIC_FRAME_RETIRE_CONNECTION_ID};
            rframe.extra = i;
            qos->PushFrame(ssl_encryption_application, std::move(rframe));
        }
        hisid_idx = frame.new_id.retired;
        return FrameResult::ok;
    case QUIC_FRAME_RETIRE_CONNECTION_ID:
        if(frame.extra >= myids.size()){
            onError(PROTOCOL_ERR, QUIC_PROTOCOL_VIOLATION);
            return FrameResult::error;
        }
        onCidChange(myids[frame.extra], true);
        return FrameResult::ok;
    case QUIC_FRAME_PATH_CHALLENGE:{
        quic_frame response{QUIC_FRAME_PATH_RESPONSE};
        memcpy(response.path_data, frame.path_data, 8);
        qos->FrontFrame(qos->GetNamespace(ssl_encryption_application), std::move(response));
        qos->sendPacket(true);
        return FrameResult::ok;
    }
    case QUIC_FRAME_PATH_RESPONSE:
        return handlePathResponseFrame(frame.path_data);
    case QUIC_FRAME_DATAGRAM:
    case QUIC_FRAME_DATAGRAM_LEN: {
        //Buffer所有权移交datagrams队列
        datagrams.emplace_back(frame.datagram.buffer);
        frame.datagram.buffer = nullptr;
        return FrameResult::ok;
    }
    default:
        if(frame.type >= QUIC_FRAME_STREAM_START_ID && frame.type <= QUIC_FRAME_STREAM_END_ID){
            return handleStreamFrame(frame.type, &frame.stream);
        } else {
            LOG("ignore unknown quic frame type: 0x%lx\n", (long)frame.type);
        }
        return FrameResult::ok;
    }
}

void QuicBase::notifyBlocked(uint64_t id) {
    if(my_sent_data + 10 * my_max_payload_size >= his_max_data) {
        quic_frame block{QUIC_FRAME_DATA_BLOCKED};
        block.extra = his_max_data;
        qos->PushFrame(ssl_encryption_application, std::move(block));
    }
    if(!canSend(id)) {
        return;
    }

    const auto& stream = streammap[id];
    if(stream.my_offset + my_max_payload_size >= stream.his_max_data) {
        quic_frame block{QUIC_FRAME_STREAM_DATA_BLOCKED};
        block.stream_data_blocked.id = id;
        block.stream_data_blocked.size = stream.his_max_data;
        qos->PushFrame(ssl_encryption_application, std::move(block));
    }
}

void QuicBase::resendFrames(pn_namespace* ns, quic_frame frame) {
    if(isClosing) {
        return;
    }
    switch(frame.type){
    case QUIC_FRAME_PADDING:
    case QUIC_FRAME_ACK:
    case QUIC_FRAME_ACK_ECN:
    case QUIC_FRAME_PING:
    case QUIC_FRAME_PATH_CHALLENGE:
    case QUIC_FRAME_PATH_RESPONSE:
    case QUIC_FRAME_DATAGRAM:
    case QUIC_FRAME_DATAGRAM_LEN:
        break; //不可重发帧：直接丢弃
    case QUIC_FRAME_CRYPTO:
    case QUIC_FRAME_HANDSHAKE_DONE:
        qos->FrontFrame(ns, std::move(frame));
        break;
    case QUIC_FRAME_RESET_STREAM:
    case QUIC_FRAME_STOP_SENDING:
        //FIXME: as rfc9000#13.3
        qos->FrontFrame(ns, std::move(frame));
        break;
    case QUIC_FRAME_MAX_DATA:
        frame.extra = my_max_data;
        qos->FrontFrame(ns, std::move(frame));
        break;
    case QUIC_FRAME_MAX_STREAM_DATA: {
        uint64_t id = frame.max_stream_data.id;
        if(streammap.count(id) == 0){
            break;
        }
        auto& stream = streammap[id];
        stream.my_max_data = stream.rb.Offset() + MAX_BUF_LEN;
        frame.max_stream_data.max = stream.my_max_data;
        qos->FrontFrame(ns, std::move(frame));
        break;
    }
    case QUIC_FRAME_MAX_STREAMS_BI: {
        frame.extra = my_max_streams_bidi;
        qos->FrontFrame(ns, std::move(frame));
        break;
    }
    case QUIC_FRAME_MAX_STREAMS_UBI: {
        frame.extra = my_max_streams_uni;
        qos->FrontFrame(ns, std::move(frame));
        break;
    }
    case QUIC_FRAME_DATA_BLOCKED:
        notifyBlocked(0);
        break;
    case QUIC_FRAME_STREAM_DATA_BLOCKED:{
        uint64_t id = frame.stream_data_blocked.id;
        notifyBlocked(id);
        break;
    }
    default:
        if(frame.type >= QUIC_FRAME_STREAM_START_ID && frame.type <= QUIC_FRAME_STREAM_END_ID){
            auto id = frame.stream.id;
            if(streammap.count(id) && (streammap[id].flags & STREAM_FLAG_STOP_SENT)) {
                break;
            }
            qos->PushFrame(ns, std::move(frame));
        }else {
            //FIXME: implement other frame type resend logic
            qos->PushFrame(ns, std::move(frame));
        }
    }
}

int64_t QuicBase::localSendWindow() {
    const pn_namespace* app_ns = qos->GetNamespace(ssl_encryption_application);
    if(isClosing || app_ns == nullptr) {
        return 0;
    }
    constexpr int64_t kCongestedBufFloor = 64 * 1024;
    size_t unsent = app_ns->pend_bytes + fullq_bytes;
    size_t pending = app_ns->pending_bytes() + fullq_bytes;
    int64_t localcap = (int64_t)MAX_BUF_LEN - (int64_t)pending;
    int64_t cwnd_left = (int64_t)qos->windowLeft() - (int64_t)unsent;
    int64_t cwnd_cap = std::max<int64_t>(cwnd_left, kCongestedBufFloor - (int64_t)pending);
    return std::min(localcap, cwnd_cap);
}

void QuicBase::wakeStreams() {
    if(localSendWindow() <= 0) {
        return;
    }
    std::vector<uint64_t> wake_ids;
    wake_ids.reserve(streammap.size());
    auto start = streammap.lower_bound(next_wake_id);
    for(auto it = start; it != streammap.end(); ++it) {
        if(canSend(it->first, true)) {
            wake_ids.push_back(it->first);
        }
    }
    for(auto it = streammap.begin(); it != start; ++it) {
        if(canSend(it->first, true)) {
            wake_ids.push_back(it->first);
        }
    }
    for(uint64_t id : wake_ids) {
        if(localSendWindow() <= 0) {
            return;
        }
        next_wake_id = id + 1;
        if(streammap.count(id) && canSend(id, true)) {
            onWrite(id);
        }
    }
}

int QuicBase::handle1RttPacket(const quic_pkt_header* header, std::deque<quic_frame>& frames) {
    auto context = &contexts[ssl_encryption_application];
    if(!SSL_is_server(ssl)) {
        keepAlive_timer = UpdateJob(std::move(keepAlive_timer), [this]{keepAlive_action();},
                                    std::min(30000, std::max((int)max_idle_timeout/2, 5000)));
    }
    while(!frames.empty()) {
        auto frame = std::move(frames.front());
        frames.pop_front();
        qos->handleFrame(context->level, header->pn, frame);
        if(frame.type == QUIC_FRAME_ACK || frame.type == QUIC_FRAME_ACK_ECN) {
            wakeStreams();
        }
        if(isClosing) {
            return 0;
        }
        if(handleFrames(context, frame) == FrameResult::error){
            return 1;
        }
    }
    return 0;
}

int QuicBase::handlePacket(const quic_pkt_header* header, std::deque<quic_frame>& frames) {
    disconnect_timer = UpdateJob(std::move(disconnect_timer),
                                 [this]{disconnect_action();}, max_idle_timeout);
    switch(header->type){
    case QUIC_PACKET_INITIAL:
    case QUIC_PACKET_HANDSHAKE:
        return handleHandshakePacket(header, frames);
    case QUIC_PACKET_RETRY:
        return handleRetryPacket(header);
    case QUIC_PACKET_1RTT:
        return handle1RttPacket(header, frames);
    case QUIC_PACKET_0RTT:
        LOGE("QUIC not implement 0-RTT packet type\n");
        return 0;
    default:
        LOGE("QUIC unknown packet type: %d\n", header->type);
        return 1;
    }
}

void QuicBase::sendData(Buffer&& bb) {
    if(isClosing) {
        LOGD(DQUIC, "drop data after close: %d, len:%zd\n", (int)bb.id, bb.len);
        return;
    }
    uint64_t id = bb.id;
    size_t len = bb.len;
    assert(streammap.count(id));

    auto& stream = streammap[id];
    assert((stream.flags & STREAM_FLAG_FIN_SENT) == 0);
    quic_frame frame{QUIC_FRAME_STREAM_START_ID | QUIC_FRAME_STREAM_LEN_F};
    if(stream.my_offset) {
        frame.type |= QUIC_FRAME_STREAM_OFF_F;
    }
    if(len == 0){
        frame.type |= QUIC_FRAME_STREAM_FIN_F;
    }
    frame.stream.id = id;
    frame.stream.length = len;
    frame.stream.offset = stream.my_offset;
    frame.stream.buffer = new Buffer(std::move(bb));
    if(len > 0) {
        stream.my_offset += len;
        my_sent_data += len;
        assert(my_sent_data <= his_max_data);
    }
    notifyBlocked(id);
    if(stream.my_offset > stream.his_max_data) {
        fullq_bytes += frame.stream.length;
        fullq.push_back(std::move(frame));
        LOGD(DQUIC, "push data [%" PRIu64"] to fullq: <%zd/%" PRIu64"> <%" PRIu64"/%" PRIu64">\n",
             id, stream.my_offset, stream.his_max_data, my_sent_data, his_max_data);
        return;
    }
    qos->PushFrame(ssl_encryption_application, std::move(frame));
    if(len == 0) {
        stream.flags |= STREAM_FLAG_FIN_SENT;
    }
    LOGD(DQUIC, "send data [%" PRIu64"]: <%zd/%" PRIu64"> <%" PRIu64"/%" PRIu64">\n",
         id, stream.my_offset, stream.his_max_data, my_sent_data, his_max_data);
    if(idle(id)){
        cleanStream(id);
    }
}

void QuicBase::sendDatagram(Buffer&& bb) {
    if(isClosing) {
        LOGD(DQUIC, "drop datagram after close: len:%zd\n", bb.len);
        return;
    }

    // Check if datagram is supported by peer
    if(his_max_datagram_frame_size == 0) {
        LOGE("(%s) peer does not support datagrams\n",
            dumpHex(hisids[hisid_idx].c_str(), hisids[hisid_idx].length()).c_str());
        return;
    }

    // Check datagram size limit
    if(bb.len > his_max_datagram_frame_size) {
        LOGE("(%s) datagram too large: %zd > %" PRIu64"\n",
            dumpHex(hisids[hisid_idx].c_str(), hisids[hisid_idx].length()).c_str(), bb.len, his_max_datagram_frame_size);
        return;
    }

    quic_frame frame{QUIC_FRAME_DATAGRAM_LEN};
    frame.datagram.length = bb.len;
    frame.datagram.buffer = new Buffer(std::move(bb));

    LOGD(DQUIC, "send datagram: %" PRIu64" bytes\n", frame.datagram.length);
    qos->PushFrame(ssl_encryption_application, std::move(frame));
}

void QuicBase::close(uint64_t error) {
    walkHandler = [this](const quic_pkt_header* header, std::deque<quic_frame>&) -> int{
        LOGD(DQUIC, "[%" PRIu64"] discard packet after cc: %d\n", header->pn, header->type);
        auto context = getContext(header->type);
        if(!context->hasKey){
            return 0;
        }
        quic_frame frame{QUIC_FRAME_CONNECTION_CLOSE_APP};
        frame.close.error = QUIC_APPLICATION_ERROR;
        qos->PushFrame(context->level, std::move(frame));
        close_timer = UpdateJob(std::move(close_timer),
                                [this]{onError(PROTOCOL_ERR, QUIC_CONNECTION_CLOSED);},
                                3 * qos->rtt.rttvar);
        return 0;
    };
    // RWER_CLOSING in quic means we have sent or recv CLOSE_CONNECTION_APP frame,
    // so we will not send CLOSE_CONNECTION_APP frame again
    if(isClosing){
        return;
    }
    isClosing = true;
    if(sslStats == SslStats::Established) {
        //we only send CLOSE_CONNECTION_APP frame after handshake now
        //TODO: but it should also be send before handshake
        close_timer = UpdateJob(std::move(close_timer),
                                [this]{onError(PROTOCOL_ERR, QUIC_CONNECTION_CLOSED);},
                                max_idle_timeout);

        quic_frame frame{QUIC_FRAME_CONNECTION_CLOSE_APP};
        frame.close.error = error;
        qos->PushFrame(ssl_encryption_application, std::move(frame));
    }else{
        close_timer = UpdateJob(std::move(close_timer),
                                [this]{onError(PROTOCOL_ERR, QUIC_CONNECTION_CLOSED);}, 0);
    }
}

void QuicBase::getAlpn(const unsigned char **s, unsigned int * len){
    SSL_get0_alpn_selected(ssl, s, len);
}

int QuicBase::setAlpn(const unsigned char *s, unsigned int len){
    ERR_clear_error();
    return ssl_get_error(ssl, SSL_set_alpn_protos(ssl, s, len));
}

bool QuicBase::checkStatelessReset(const void *may_be_token) {
    assert(hisids.size() == 1 || hisids.size() == histoken.size());
    for(auto i = hisid_idx; i < hisids.size(); i++){
        if(histoken[i].empty()){
            continue;
        }
        assert(histoken[i].length() == QUIC_TOKEN_LEN);
        if(memcmp(histoken[i].data(), may_be_token, QUIC_TOKEN_LEN) == 0){
            return true;
        }
    }
    return false;
}

void QuicBase::walkPacket(Buffer&& bb) {
    my_received_data_total += bb.len;
    const size_t datagram_len = bb.len;

    if(isClosing) {
        LOGD(DQUIC, "drop packet after cc: %zd\n", datagram_len);
        return;
    }

    Buffer rest = std::move(bb);
    while (rest.len) {
        if (*(const unsigned char*)rest.data() == 0) {
            rest.reserve(1); //合并包之间的padding
            continue;
        }
        QuicCursor mc((const unsigned char*)rest.data(), rest.len);
        auto meta = unpack_meta(mc, QUIC_CID_LEN);
        if (!meta) {
            LOGE("QUIC meta unpack failed, disacrd it, datagram: %zd, remain: %zd\n",
                 datagram_len, rest.len);
            return;
        }
        quic_pkt_header header;
        static_cast<quic_meta&>(header) = std::move(*meta);
        const size_t body_len = rest.len - mc.length();
        //切出本包子区：末包移交独占(原地解密)，其余与rest共享(解密时COW分裂)
        Buffer body = rest;
        body.truncate(body_len);
        rest.reserve(body_len);
        if(rest.len == 0){
            rest = Buffer(nullptr);
        }
        //decode_packet原地解密后此指针仍有效：独占时不搬移，COW时原始块由rest持有
        const unsigned char* body_start = (const unsigned char*)body.data();
        //RFC 9000 §14.1: a datagram carrying an Initial packet must be at least 1200 bytes
        if (header.type == QUIC_PACKET_INITIAL && datagram_len < QUIC_INITIAL_LIMIT) {
            LOGE("QUIC initial datagram too small: %zd\n", datagram_len);
            return;
        }

        // Verify Retry Integrity Tag for retry packets
        if (header.type == QUIC_PACKET_RETRY && ctx != nullptr && !originDcid.empty()) {
            if (!verify_retry_integrity_tag(body_start, body_len, originDcid, header.version)) {
                LOGE("QUIC Retry packet integrity verification failed\n");
                return;
            }
            LOGD(DQUIC, "QUIC Retry packet integrity verified successfully\n");
        }
        if(ctx == nullptr && header.type == QUIC_PACKET_INITIAL && originDcid.empty()){
            //Init something for server
            originDcid = header.dcid;
            if(quic_generate_initial_key(0, header.dcid.data(), header.dcid.length(), &contexts[0].write_secret, header.version) ||
                quic_generate_initial_key(1, header.dcid.data(), header.dcid.length(), &contexts[0].read_secret, header.version)) {
                return;
            }
            qos->KeyGot(ssl_encryption_initial);
            contexts[0].hasKey = true;
            onCidChange(originDcid, false);
            chosen_version = header.version;

            char quic_params[QUIC_INITIAL_LIMIT];
            SSL_set_quic_transport_params(ssl, (const uint8_t*)quic_params, generateParams(quic_params));
        }
        if (header.dcid != myids[myid_idx] && header.dcid != originDcid) {
            if(checkStatelessReset(body_start + body_len - QUIC_TOKEN_LEN)){
                LOGE("QUIC stateless reset with unkwnon dcid: %s\n",
                     dumpHex(header.dcid.data(), header.dcid.length()).c_str());
                onError(PROTOCOL_ERR, QUIC_CONNECTION_REFUSED);
                return;
            }
            LOG("QUIC discard unknown dcid: %s\n",
                dumpHex(header.dcid.data(), header.dcid.length()).c_str());
            return;
        }
        std::deque<quic_frame> frames;
        if (header.type != QUIC_PACKET_RETRY) {
            auto context = getContext(header.type);
            if (!context->hasKey) {
                LOG("quic key for level %d is invalid, discard it (%zd).\n", context->level, body_len);
                continue;
            }
            header.pn_base = qos->GetLargestPn(context->level) + 1;
            auto status = decode_packet(std::move(body), &header, &context->read_secret, &frames);
            if (status == quic_decode_status::conn_error) {
                //AEAD已通过：对端认证后仍发畸形帧，按RFC 9000断连
                LOGE("QUIC malformed frames in authenticated packet, type: 0x%02x, pn: %" PRIu64 "\n",
                     header.type, header.pn);
                onError(PROTOCOL_ERR, QUIC_FRAME_ENCODING_ERROR);
                return;
            }
            if (status != quic_decode_status::ok || frames.empty()) {
                LOGD(DQUIC, "QUIC packet unpack failed, check stateless reset: %s\n",
                     dumpHex(header.dcid.data(), header.dcid.length()).c_str());
                if(checkStatelessReset(body_start + body_len - QUIC_TOKEN_LEN)){
                    LOGE("QUIC stateless reset\n");
                    onError(PROTOCOL_ERR, QUIC_CONNECTION_REFUSED);
                    return;
                }
                LOGE("QUIC packet unpack failed, discard it, type: 0x%02x, flag: %d, version: %u\n",
                     header.type, header.flags, header.version);
                return;
            }
        }
        LOGD(DQUIC, "%s -> %s [%" PRIu64"], type: 0x%02x, length: %zd\n",
             dumpHex(header.scid.data(), header.scid.length()).c_str(),
             dumpHex(header.dcid.data(), header.dcid.length()).c_str(),
             header.pn, header.type, body_len);
        int ret = walkHandler(&header, frames);
        if(ret) {
            return;
        }
    }
}

void QuicBase::walkPackets(Buffer&& buff) {
    walkPacket(std::move(buff));
    if(!isClosing) {
        sinkData(0);
    }
}

void QuicBase::reset(uint64_t id, uint32_t code) {
    if(streammap.count(id) == 0){
        return;
    }
    auto& stream = streammap[id];
    if((stream.flags & STREAM_FLAG_FIN_SENT) == 0){
        stream.flags |= STREAM_FLAG_FIN_SENT;
        quic_frame frame{QUIC_FRAME_RESET_STREAM};
        frame.reset.id = id;
        frame.reset.error = code;
        frame.reset.fsize = stream.my_offset;
        qos->PushFrame(ssl_encryption_application, std::move(frame));
    }
    if((stream.flags & STREAM_FLAG_STOP_SENT) ==0){
        stream.flags |= STREAM_FLAG_STOP_SENT;
        quic_frame frame{QUIC_FRAME_STOP_SENDING};
        frame.stop.id = id;
        frame.stop.error = code;
        qos->PushFrame(ssl_encryption_application, std::move(frame));
    }
}

ssize_t QuicBase::window(uint64_t id) {
    if(streammap.count(id) == 0){
        return 0;
    }
    const auto& stream = streammap[id];
    if(stream.flags & STREAM_FLAG_FIN_SENT) {
        return 0;
    }
    assert(my_sent_data <= his_max_data);
    int64_t streamcap = stream.his_max_data > stream.my_offset
                        ? (int64_t)(stream.his_max_data - stream.my_offset) : 0;
    int64_t globalcap = his_max_data > my_sent_data
                        ? (int64_t)(his_max_data - my_sent_data) : 0;
    int64_t res = std::min({streamcap, globalcap, localSendWindow()});
    return res > 0 ? (ssize_t)res : 0;
}

size_t QuicBase::rlength(uint64_t id) {
    if(id == 0) {
        return rblen;
    }
    if(streammap.count(id) == 0){
        return 0;
    }
    return streammap[id].rb.continuous_length();
}

bool QuicBase::idle(uint64_t id){
    if(streammap.count(id) == 0){
        return true;
    }
    //这里收到reset也不认为是idle，因为即使收到reset，也不代表本端不会继续发送数据
    const auto& stream = streammap[id];
    bool send_closed = false;
    bool recv_closed = false;
    if(stream.flags & STREAM_FLAG_FIN_SENT){
        send_closed = true;
    }
    if(stream.flags & (STREAM_FLAG_FIN_DELIVED | STREAM_FLAG_RESET_DELIVERED)){
        assert(stream.rb.length() == 0);
        recv_closed = true;
    }
    if((stream.flags & STREAM_FLAG_STOP_SENT) && (stream.flags & STREAM_FLAG_FIN_RECVD)){
        //这种情况下，stop sending已经发送了，但是因为对方已经发送了fin标记
        //因此不会回复reset包了，而应用层因为已经调用了reset，后续也不会接受fin标记
        //我们就视为fin标记已经被消费了
        recv_closed = true;
    }

    if(isBidirect(id)){
        return send_closed && recv_closed;
    }
    if(isLocal(id)){
        return send_closed;
    }
    return recv_closed;
}

bool QuicBase::canSend(uint64_t id, bool checkWindow) {
    if(streammap.count(id) == 0){
        return true;
    }
    const auto& stream = streammap[id];
    if(stream.flags & STREAM_FLAG_FIN_SENT){
        return false;
    }
    if (checkWindow) {
        if (stream.his_max_data <= stream.my_offset) {
            return false;
        }
        if (his_max_data <= my_sent_data) {
            return false;
        }
    }
    if(isBidirect(id)) {
        return true;
    }
    return isLocal(id);
}

void QuicBase::sinkData(uint64_t id, QuicStreamStatus &status) {
    if(status.flags & (STREAM_FLAG_FIN_DELIVED | STREAM_FLAG_RESET_RECVD)){
        return;
    }
    auto& rb = status.rb;
    assert(rblen >= rb.continuous_length());
    if(rb.continuous_length() > 0){
        Buffer bb = rb.get();
        bb.id = id;
        size_t eaten = onRead(std::move(bb));
        LOGD(DQUIC, "consume data [%" PRIu64"]: %zd - %zd, left: %zd\n",
             id, rb.Offset(), rb.Offset() + eaten, rb.continuous_length() - eaten);
        rb.consume(eaten);
        rblen -= eaten;
    }

    if((status.flags & STREAM_FLAG_FIN_RECVD) &&
       (rb.Offset() == status.finSize || status.flags & STREAM_FLAG_RESET_RECVD))
    {
        assert((status.flags & STREAM_FLAG_FIN_DELIVED) == 0);
        //在QuicRWer中，我们不用 ReadEOF状态，因为它是对整个连接的，而不是对某个stream的
        onRead({nullptr, id});
        LOGD(DQUIC, "consume EOF [%" PRIu64"]: %zd\n", id, rb.Offset());
        status.flags |= STREAM_FLAG_FIN_DELIVED;
    }

    if(!isBidirect(id) && isLocal(id)) {
        return;
    }
    auto shouldSendMaxStreamData = [](QuicStreamStatus& status) -> bool {
        if((status.flags & STREAM_FLAG_FIN_RECVD) && status.my_max_data >= status.finSize){
            return false;
        }
        uint64_t rcap = status.rb.Offset() + MAX_BUF_LEN;
        if((status.my_max_data - status.his_offset < BUF_LEN || status.flags & STREAM_FLAG_BLOCKED)
            && rcap > status.my_max_data)
        {
            return true;
        }
        if(rcap - status.my_max_data < BUF_LEN){
            return false;
        }
        return true;
    };
    if(shouldSendMaxStreamData(status)){
        status.my_max_data =  rb.Offset() + MAX_BUF_LEN;
        quic_frame frame{QUIC_FRAME_MAX_STREAM_DATA};
        frame.max_stream_data.id = id;
        frame.max_stream_data.max = status.my_max_data;
        qos->PushFrame(ssl_encryption_application, std::move(frame));
        status.flags &= ~STREAM_FLAG_BLOCKED;
    }
}

void QuicBase::sinkData(uint64_t id) {
    std::list<uint64_t> to_clean;
    if(id == 0) {
        for (auto& [id, stream]: streammap) {
            if((stream.flags & STREAM_FLAG_RESET_DELIVERED) == 0){
                sinkData(id, stream);
            } else {
                rblen -= stream.rb.continuous_length();
                stream.rb.consume(stream.rb.length());
            }
            if (idle(id)) {
                to_clean.push_back(id);
            }
        }
        while(!datagrams.empty()) {
            auto bb = datagrams.front();
            onDatagram(std::move(*bb));
            delete bb;
            datagrams.pop_front();
        }
    } else if(streammap.count(id)){
        auto& stream = streammap[id];
        if((stream.flags & STREAM_FLAG_RESET_DELIVERED) == 0){
            sinkData(id, stream);
        } else{
            rblen -= stream.rb.continuous_length();
            stream.rb.consume(stream.rb.length());
        }
        if (idle(id)) {
            to_clean.push_back(id);
        }
    }
    //必须先清理再补充额度：cleanStream会累加remote_*_released，放在后面会导致本轮释放的额度要到下一轮sinkData才通告给对端
    for(auto& i: to_clean){
        cleanStream(i);
    }
    if (my_max_data - my_received_data <= 50 * 1024 * 1024) {
        my_max_data += 50 * 1024 * 1024;
        quic_frame frame{QUIC_FRAME_MAX_DATA};
        frame.extra = my_max_data;
        qos->PushFrame(ssl_encryption_application, std::move(frame));
    }
    expandStreams(my_max_streams_bidi, my_max_streams_uni);
}

uint64_t QuicBase::createBiStream() {
    uint64_t id = nextLocalBiId;
    nextLocalBiId += 4;
    QuicStreamStatus stat{};
    stat.my_max_data = my_max_stream_data_bidi_local;
    stat.his_max_data = his_max_stream_data_bidi_remote;
    streammap.emplace(id, std::move(stat));
    return id;
}

uint64_t QuicBase::createUbiStream() {
    uint64_t id = nextLocalUbiId;
    nextLocalUbiId += 4;
    QuicStreamStatus stat{};
    stat.my_max_data = 0;
    stat.his_max_data = his_max_stream_data_uni;
    streammap.emplace(id, std::move(stat));
    return id;
}

void QuicBase::disconnect_action() {
    if(isClosing){
        return;
    }
    onError(PROTOCOL_ERR, QUIC_NO_ERROR);
}

void QuicBase::keepAlive_action() {
    assert(contexts[ssl_encryption_application].hasKey);
    if(isClosing){
        return;
    }
    qos->FrontFrame(qos->GetNamespace(ssl_encryption_application), quic_frame{QUIC_FRAME_PING});
    qos->sendPacket(true);
    //如果没收到回复，那么就在5s后重试
    keepAlive_timer = UpdateJob(std::move(keepAlive_timer), [this]{keepAlive_action();},
                                std::min(30000, std::max((int)max_idle_timeout/2, 5000)));
}

void QuicBase::dump(Dumper dp, void* param) {
    dp(param, "%s -> %s, max_payload: %zd, max_bistream: %zd/%zd, max_unistream: %zd/%zd\n"
              "read: %zd/%zd, write: %zd/%zd, my_window: %zd, his_window: %zd, "
              "rlen: %zd, fullq: %zd, wlen: %zd, congestion_window: %d, %s, pto: %zd\n",
       dumpHex(myids[myid_idx].c_str(), myids[myid_idx].length()).c_str(),
       dumpHex(hisids[hisid_idx].c_str(), hisids[hisid_idx].length()).c_str(),
       his_max_payload_size,
       my_received_max_bidistream_id/4, my_max_streams_bidi,
       my_received_max_unistream_id/4, my_max_streams_uni,
       my_received_data, my_received_data_total,
       my_sent_data, my_sent_data_total,
       my_max_data - my_received_data,
       his_max_data - my_sent_data,
       rblen, fullq.size(),
       qos->PendingSize(ssl_encryption_application), (int)qos->windowLeft(),
       dumpNetStat(netStat()).c_str(),
       qos->pto_timeouts);
    for(const auto& [id, stream]: streammap){
        auto ranges = stream.rb.get_ranges();
        dp(param, "  0x%lx: rlen: %zd-%zd/%zd, rcap: %zd, my_window: %zd/%zd, his_window: %zd/%zd, flags: 0x%08x\n",
           id, ranges[0].start, ranges[0].end, ranges.back().end,
           stream.rb.cap(), stream.my_max_data - stream.his_offset, stream.his_offset,
           stream.his_max_data - stream.my_offset, stream.my_offset, stream.flags);
    }
}

size_t QuicBase::mem_usage() {
    size_t usage = sizeof(*this) + qos->mem_usage();
    usage += myids.size() * sizeof(std::string);
    for(const auto& id: myids) {
        usage += id.capacity();
    }
    usage += hisids.size() * sizeof(std::string);
    for(const auto& id: hisids) {
        usage += id.capacity();
    }
    usage += histoken.size() * sizeof(std::string);
    for(const auto& token: histoken) {
        usage += token.capacity();
    }
    usage += initToken.length() + originDcid.length();
    for(const auto& [id, stream] : streammap) {
        usage += sizeof(id) + sizeof(stream);
        usage += stream.rb.cap() + stream.rb.length();
    }
    usage += fullq.size() * sizeof(quic_frame);
    for(const auto& frame: fullq) {
        usage += frame_size(frame);
    }
    return usage;
}


QuicRWer::QuicRWer(const Destination& dest, std::shared_ptr<IRWerCallback> cb):
        QuicBase(dest.addr.hostname), SocketRWer(dest, std::move(cb))
{
    assert(protocol == Protocol::QUIC);
    con_failed_job = UpdateJob(std::move(con_failed_job),
                               [this]{connectFailed(ETIMEDOUT);}, 2000);
}

void QuicRWer::apply_ech() {
#ifdef HAVE_ECH
    sockaddr_storage addr{};
    if(storage_aton(hostname, 0, &addr) == 1) {
        return; //IP直连没有SNI，ech无意义
    }
    if(!ech_config.empty()) {
        if(SSL_set1_ech_config_list(ssl, (const uint8_t*)ech_config.data(), ech_config.size()) == 1) {
            //ECH仅在TLS1.3中定义(QUIC本身就只有TLS1.3)
            LOGD(DQUIC, "(%s) offer ech, config: %zd bytes\n", hostname, ech_config.size());
        }else{
            LOGE("(%s) invalid ech config list, fallback to plain sni\n", hostname);
            ERR_clear_error();
        }
    }else if(opt.ech_mode == Auto) {
        SSL_set_enable_ech_grease(ssl, 1);
        LOGD(DQUIC, "(%s) offer grease ech\n", hostname);
    }
#endif
}

QuicRWer::QuicRWer(int fd, const sockaddr_storage *peer, SSL_CTX *ctx, Quic_server* server):
        QuicBase(ctx),
        SocketRWer(fd, peer, ISocketCallback::create()->onError([](int, int){})),
        server(server)
{
    server->rwers.emplace(myids[0], this);
}

ssize_t QuicRWer::writem(const struct iovec *iov, int iovcnt) {
    if(iovcnt == 1) {
        return write(getFd(), iov[0].iov_base, iov[0].iov_len) == (int)iov[0].iov_len ? 1 : -1;
    }
    return ::writem(getFd(), iov, iovcnt);
}

void QuicRWer::onConnected() {
    connected(addrs.front());
}

size_t QuicRWer::onRead(Buffer&& bb) {
    assert(!(flags & RWER_READING));
    flags |= RWER_READING;
    defer([this]{ flags &= ~RWER_READING;});
    if(auto cb = callback.lock(); cb) {
        return cb->readCB(std::move(bb));
    }
    return 0;
}

void QuicRWer::onDatagram(Buffer&& bb) {
    if(auto cb = std::dynamic_pointer_cast<IQuicCallback>(callback.lock()); cb) {
        cb->datagramCB(std::move(bb));
    }
}

void QuicRWer::onWrite(uint64_t id) {
    if(auto cb = callback.lock(); cb) {
        cb->writeCB(id);
    }
}

void QuicRWer::onReset(uint64_t id, uint32_t error) {
    if(auto cb = std::dynamic_pointer_cast<IQuicCallback>(callback.lock()); cb) {
        cb->resetCB(id, error);
    }
}

void QuicRWer::onCidChange(const std::string &cid, bool retired) {
    if (retired) {
        server->rwers.erase(cid);
        LOGD(DQUIC, "Retired connection ID: %s\n", dumpHex(cid.c_str(), cid.size()).c_str());
    } else {
        server->rwers.emplace(cid, this);
        LOGD(DQUIC, "Added new connection ID: %s\n", dumpHex(cid.c_str(), cid.size()).c_str());
    }
}

QuicBase::FrameResult QuicRWer::handlePathResponseFrame(const char* response) {
    if(!server) {  // Server-side only
        return FrameResult::error;
    }
    for (size_t i = 0; i < paths.size(); ++i) {
        auto& path = paths[i];
        if (memcmp(path.challenge_data, response, 8) == 0) {
            if (path.validated) {
                return FrameResult::ok;
            }
            path.validated = true;
            active_path_idx = i;

            // Rebuild socket connection to the new client address first
            int fd = buildFdToAddress(&path.local_addr, &path.remote_addr);
            if (fd < 0) {
                return FrameResult::error;
            }
            setFd(fd);
            setEvents(RW_EVENT::READ);
            // Generate new connection ID after successful socket rebuild
            LOGD(DQUIC, "Path validation successful, providing new connection ID\n");
            qos->Migrated();
            generateNewConnectionId();
            return FrameResult::ok;
        }
    }
    LOGD(DQUIC, "received PATH_RESPONSE for unknown challenge\n");
    return FrameResult::ok;
}


int QuicRWer::handleRetryPacket(const quic_pkt_header *header) {
    if(initToken.empty()) {
        con_failed_job = UpdateJob(std::move(con_failed_job),
                                   [this]{connect();}, 20000);
    }
    return QuicBase::handleRetryPacket(header);
}

void QuicRWer::onError(int type, int code) {
    if (type == PROTOCOL_ERR && code == PATH_LOST_ERR) {
        if(!server && !isClosing && !migrating){
            migrating = true;
            LOG("QUIC path lost, migrating connection [%d]\n", getFd());
            setNone();
            triggerMigration();
        }
        return;
    } else if (type == PROTOCOL_ERR && code == QUIC_CONNECTION_CLOSED) {
        if(auto cb = callback.lock(); cb) {
            cb->closeCB();
        }
    } else {
        stats = RWerStats::Error;
        if (auto cb = callback.lock(); cb) {
            cb->errorCB(type, code);
        }
    }
}

bool QuicRWer::IsConnected() {
    return sslStats == SslStats::Established;
}

void QuicRWer::ReadData() {
    Block blk(IOV_MAX*max_datagram_size);
    static iovec iov[IOV_MAX];
    for(size_t i = 0; i < IOV_MAX; i++) {
        iov[i].iov_base = (char*)blk.data() + i * max_datagram_size;
        iov[i].iov_len = max_datagram_size;
    }
    ssize_t ret = readm(getFd(), iov, IOV_MAX);
    LOGD(DQUIC, "readm from %d, size: %zd ret:%d\n", getFd(), (size_t)IOV_MAX, (int)ret);
    if (ret < 0 && errno == EAGAIN) {
        return;
    }
    if (ret < 0) {
        LOG("ignore socket error for quic [%d]: %s", getFd(), strerror(errno));
        return;
    }
    //readm把每个数据报的实际长度回填到iov_len；数据报按槽位排布在块内
    size_t end = ret > 0 ? (ret - 1) * max_datagram_size + iov[ret-1].iov_len : 0;
    Buffer all(std::move(blk), end);
    for(ssize_t i = 0; i < ret; i++) {
        if(iov[i].iov_len == 0){
            continue;
        }
        received_packets++;
        Buffer d = all; //共享视图
        d.reserve(i * max_datagram_size);
        d.truncate(iov[i].iov_len);
        if(i + 1 == ret){
            all = Buffer(nullptr); //末个数据报移交独占，避免解密时COW
        }
        walkPacket(std::move(d));
    }
    if(!isClosing) {
        sinkData(0);
    }
}

void QuicRWer::Send(Buffer&& bb) {
    if(stats == RWerStats::Error){
        return;
    }
    sendData(std::move(bb));
}

void QuicRWer::ConsumeRData(uint64_t id) {
    if (stats == RWerStats::Error) {
        return;
    }
    sinkData(id);
}


size_t QuicRWer::rlength(uint64_t id) {
    return QuicBase::rlength(id);
}

void QuicRWer::Unblock(uint64_t id) {
    if ((flags & (RWER_READING | RWER_CLOSING)) || stats != RWerStats::Connected) {
        return;
    }
    if (rlength(id) > 0) {
        ConsumeRData(id);
    }
}

void QuicRWer::waitconnectHE(RW_EVENT events) {
    if (!!(events & RW_EVENT::ERROR)) {
        int error  = checkSocket(__PRETTY_FUNCTION__);
        con_failed_job = UpdateJob(std::move(con_failed_job),
                                   ([this, error]{connectFailed(error);}), 0);
        return;
    }
    if (!!(events & RW_EVENT::WRITE)) {
        assert(!addrs.empty());
        apply_ech();
        if (doSslConnect(hostname)) {
            return;
        }
        setEvents(RW_EVENT::READ);
        handleEvent = (void (Ep::*)(RW_EVENT))&QuicRWer::defaultHE;
        con_failed_job = UpdateJob(std::move(con_failed_job),
                                   [this]{connectFailed(ETIMEDOUT);}, 2000);
    }
}

void QuicRWer::Close() {
    if (flags & RWER_CLOSING) {
        return;
    }
    flags |= RWER_CLOSING;
    if(stats == RWerStats::Error) {
        setEvents(RW_EVENT::NONE);
        if(auto cb = callback.lock(); cb) {
            close_timer = UpdateJob(std::move(close_timer), [cb]{cb->closeCB();}, 0);
        }
    }else if(getFd() >= 0) {
        handleEvent = (void (Ep::*)(RW_EVENT))&QuicRWer::closeHE;
        setEvents(RW_EVENT::READ);
        close(QUIC_APPLICATION_ERROR);
    } else {
        return onError(PROTOCOL_ERR, QUIC_NO_ERROR);
    }
}

void QuicRWer::closeHE(RW_EVENT events) {
    if(!!(events & RW_EVENT::ERROR)) {
        return onError(PROTOCOL_ERR, QUIC_CONNECTION_CLOSED);
    }
    if(!(events & RW_EVENT::READ)) {
        return;
    }
    while(true) {
        Buffer buff(max_datagram_size);
        ssize_t ret = read(getFd(), buff.mutable_data(), max_datagram_size);
        LOGD(DQUIC, "read from %d when closing, size: %d ret:%d\n", getFd(), (int)max_datagram_size, (int)ret);
        if (ret < 0 && errno == EAGAIN) {
            return;
        }
        if (ret < 0) {
            LOGE("read error when closing %d: %s\n", getFd(), strerror(errno));
            return onError(PROTOCOL_ERR, QUIC_NO_ERROR);
        }
        buff.truncate(ret);
        walkPacket(std::move(buff));
    }
}

void QuicRWer::ErrorHE(int type, int code) {
    if(type == SOCKET_ERR && code == EMSGSIZE) {
#if defined(IP_MTU) && defined(IPV6_MTU)
        int mtu;
        socklen_t mtulen = sizeof(mtu);
        bool isIpv6 = addrs.front().ss_family == AF_INET6;
        if(isIpv6) {
            if(getsockopt(getFd(), IPPROTO_IPV6, IPV6_MTU, &mtu, &mtulen) == 0) {
                mtu -= 40 + 8; //ipv6 header + udp header
                goto success;
            }
        } else {
            if(getsockopt(getFd(), IPPROTO_IP, IP_MTU, &mtu, &mtulen) == 0) {
                mtu -= 20 + 8; //ipv4 header + udp header
                goto success;
            }
        }
        LOGE("faile to get ip_mtu: %s\n", strerror(errno));
        return RWer::ErrorHE(type, code);
success:
        if(mtu < (int)his_max_payload_size) {
            LOG("quic max payload size reduce to %d due to pmtu\n", mtu);
            his_max_payload_size = mtu;
        }
#else
        his_max_payload_size =  1200;
#endif
    } else if(type == SOCKET_ERR) {
        LOG("get socket error for quic [%d]: %s\n", getFd(), strerror(code));
        onError(PROTOCOL_ERR, PATH_LOST_ERR);
    } else {
        RWer::ErrorHE(type, code);
    }
}


int QuicRWer::buildFdToAddress(const sockaddr_storage* local_addr, const sockaddr_storage* remote_addr) {
    // Create new socket
    int fd = ListenUdp(local_addr, nullptr);
    if (fd < 0) {
        LOGE("Failed to create new socket for migration: %s\n", strerror(errno));
        return -1;
    }

    // Connect to server using resolved address - let system choose local address
    socklen_t socklen = (remote_addr->ss_family == AF_INET) ?
                        sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    if (::connect(fd, (sockaddr*)remote_addr, socklen) == 0) {
        SetUdpOptions(fd, remote_addr);
        return fd;
    }
    LOGE("Failed to connect new socket: %s\n", strerror(errno));
    close(fd);
    return -1;
}

// Connection Migration Implementation
void QuicRWer::sendPathChallenge(const sockaddr_storage* local_addr, const sockaddr_storage* remote_addr) {
    // Only server-side connections should send path challenges
    if (!server) {
        LOGD(DQUIC, "Client connections don't send path challenges\n");
        return;
    }

    // Check if this path already exists
    for (size_t i = 0; i < paths.size(); ++i) {
        const auto& path = paths[i];
        if (memcmp(&path.local_addr, local_addr, sizeof(sockaddr_storage)) == 0 &&
            memcmp(&path.remote_addr, remote_addr, sizeof(sockaddr_storage)) == 0) {
            if (path.validated || path.challenge_time > 0) {
                LOGD(DQUIC, "Path already validated or challenging\n");
                return;
            }
            // Path exists but not validated, send challenge again
            auto& existing_path = paths[i];
            quic_frame challenge{QUIC_FRAME_PATH_CHALLENGE};
            memcpy(challenge.path_data, existing_path.challenge_data, 8);
            if (sendFrameDirectly(challenge, remote_addr)) {
                existing_path.challenge_time = getmtime();
            } else {
                LOGE("Failed to send PATH_CHALLENGE to existing path\n");
                return;
            }

            // Set validation timeout
            path_validation_timer = UpdateJob(std::move(path_validation_timer),
                                             [this] { pathValidationTimeout(); }, 3000);
            LOGD(DQUIC, "Re-sent PATH_CHALLENGE for existing path %zu\n", i);
            return;
        }
    }

    // Add new path
    PathInfo path;
    path.local_addr = *local_addr;
    path.remote_addr = *remote_addr;
    path.validated = false;
    path.challenge_time = 0;

    // Generate random challenge data
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint8_t> dis(0, 255);
    for (auto& b : path.challenge_data) {
        b = dis(gen);
    }

    paths.push_back(path);
    size_t path_idx = paths.size() - 1;

    // Send challenge for the new path
    quic_frame challenge{QUIC_FRAME_PATH_CHALLENGE};
    memcpy(challenge.path_data, path.challenge_data, 8);
    if (sendFrameDirectly(challenge, remote_addr)) {
        paths[path_idx].challenge_time = getmtime();
    } else {
        LOGE("Failed to send PATH_CHALLENGE to new path\n");
        paths.pop_back();  // Remove the failed path
        return;
    }

    // Set validation timeout
    path_validation_timer = UpdateJob(std::move(path_validation_timer),
                                     [this] { pathValidationTimeout(); }, 3000);
    LOGD(DQUIC, "Started path validation for new address: %s\n", storage_ntoa(remote_addr));
}

bool QuicRWer::sendFrameDirectly(const quic_frame& frame, const sockaddr_storage* remote_addr) {
    // Check if application level encryption is available
    if (!contexts[ssl_encryption_application].hasKey) {
        LOGE("sendPathChallengeDirectly: application encryption not ready\n");
        return false;
    }

    // Create a minimal packet with just the PATH_CHALLENGE frame
    char buffer[256];
    QuicCursor fc(buffer, sizeof(buffer));
    if(!fc.put_frame(frame)){
        LOGE("failed to pack path challenge frame\n");
        return false;
    }
    size_t frame_len = sizeof(buffer) - fc.length();

    pn_namespace* ns = qos->GetNamespace(ssl_encryption_application);
    uint64_t packet_number = ns->current_pn;
    uint64_t ack_base = qos->GetLargestPn(ssl_encryption_application);

    char packet_buffer[max_datagram_size];
    size_t packet_len = envelop(ssl_encryption_application,
                               packet_number,
                               ack_base,
                               buffer, frame_len, packet_buffer, sizeof(packet_buffer));

    if (packet_len == 0) {
        LOGE("Failed to create QUIC packet for PATH_CHALLENGE\n");
        return false;
    }

    socklen_t socklen = (remote_addr->ss_family == AF_INET) ?
                        sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    ssize_t ret = sendto(getFd(), packet_buffer, packet_len, 0, (const sockaddr*)remote_addr, socklen);
    if (ret < 0) {
        LOGE("send path challenge, sendto failed: %s\n", strerror(errno));
        return false;
    }

    ns->current_pn = packet_number + 1;
    LOGD(DQUIC, "Successfully sent PATH_CHALLENGE directly to %s with PN=%" PRIu64"\n",
         storage_ntoa(remote_addr), packet_number);
    return true;
}

void QuicRWer::pathValidationTimeout() {
    uint32_t current_time = getmtime();
    bool has_pending = false;

    for (size_t i = 0; i < paths.size(); ++i) {
        auto& path = paths[i];
        if (path.validated || path.challenge_time == 0) {
            continue;
        }
        if (current_time - path.challenge_time > 3000) {  // 3000ms timeout
            // Path validation failed, mark as invalid
            LOGD(DQUIC, "Path %zu validation timeout\n", i);
            path.challenge_time = 0;
        } else {
            has_pending = true;
        }
    }

    if (has_pending) {
        // Reschedule timer for remaining validations
        path_validation_timer = UpdateJob(std::move(path_validation_timer),
                                         [this] { pathValidationTimeout(); }, 1000);
    } else {
        path_validation_timer = nullptr;
    }
}

bool QuicRWer::triggerMigration() {
    if (server) {
        // Server connections don't initiate migration
        LOGD(DQUIC, "server-side migration not supported\n");
        return false;
    }
    if (flags & RWER_CLOSING) {
        return false;
    }

    LOGD(DQUIC, "triggering client-side connection migration\n");
    // Use the resolved address from SocketRWer's addrs queue
    if (addrs.empty()) {
        //地址耗尽:不同网络的解析结果不同，重新解析
        resolveForMigration();
        return true;
    }

    auto& server_addr = addrs.front();
    // Create new socket
    int new_fd = Connect(&server_addr, SOCK_DGRAM, nullptr);
    if (new_fd < 0) {
        //忽略所有socket相关的错误，依赖keepalive定时重试，超时后释放
        LOGE("Failed to create new socket for migration: %s\n", strerror(errno));
        //淘汰失败地址，轮换到下一个；队列轮空后由入口触发重解析
        addrs.pop();
        keepAlive_timer = UpdateJob(std::move(keepAlive_timer), [this]{triggerMigration();}, 2000);
        return true;
    }

    SetUdpOptions(new_fd, &server_addr);
    setFd(new_fd);
    setEvents(RW_EVENT::READ);
    migrating = false;

    // Send ping immediately after migration to test the new path
    quic_frame ping{QUIC_FRAME_PING};
    sendFrameDirectly(ping, &server_addr);

    LOGD(DQUIC, "Client migration successful to %s\n", storage_ntoa(&server_addr));
    qos->Migrated();
    //握手期没有应用层密钥(keepAlive_action会assert)，跳过，待首个1-RTT包后再发
    if(sslStats == SslStats::Established) {
        keepAlive_timer = UpdateJob(std::move(keepAlive_timer), [this]{keepAlive_action();}, 2000);
    }
    return true;
}

void QuicRWer::resolveForMigration() {
    LOGD(DQUIC, "re-resolving %s for migration\n", hostname);
    query_host(hostname, MigrationDnscallback, shared_from_this());
}

void QuicRWer::MigrationDnscallback(const Host_Result& result)
{
    //param经shared_ptr<void>传递，多重继承下需先回SocketRWer(偏移0)再动态下转
    std::shared_ptr<QuicRWer> rwer = std::dynamic_pointer_cast<QuicRWer>(
        std::static_pointer_cast<SocketRWer>(result.param));
    if(rwer->flags & RWER_CLOSING){
        return;
    }
    QuicRWer* rw = rwer.get();
    if (result.error || result.addrs.empty()) {
        LOGE("migration dns resolve failed: %d\n", result.error);
        rwer->keepAlive_timer = UpdateJob(std::move(rwer->keepAlive_timer),
                                          [rw]{rw->resolveForMigration();}, 5000);
        return;
    }
    //用当前网络的解析结果整体替换旧地址
    std::queue<sockaddr_storage> empty;
    rwer->addrs.swap(empty);
    for(const auto& i: result.addrs){
        sockaddr_storage addr = i;
        ((sockaddr_in6*)&addr)->sin6_port = htons(rwer->port);
        rwer->addrs.push(addr);
    }
    rwer->keepAlive_timer = UpdateJob(std::move(rwer->keepAlive_timer),
                                      [rw]{rw->triggerMigration();}, 0);
}

QuicRWer::~QuicRWer() {
    if(server == nullptr){
        return;
    }
    for(const auto& id: myids){
        server->rwers.erase(id);
    }
    server->rwers.erase(originDcid);
    path_validation_timer = nullptr;
}

void QuicRWer::dump_status(Dumper dp, void *param) {
    if(hostname[0]) {
        dp(param, "Quic <%d> (%s  %s), stats: %d, events: %s\n",
                getFd(), hostname, dumpAddr(getDst()).c_str(),
                (int)stats, events_string[(int)getEvents()]);
    }else {
        dp(param, "Quic <%d> (%s - %s), stats: %d, events: %s\n",
                getFd(), dumpAddr(getSrc()).c_str(), dumpAddr(getDst()).c_str(),
                (int)stats, events_string[(int)getEvents()]);
    }
    return dump(dp, param);
}

NetStat QuicRWer::getNetStat() {
    return netStat();
}

size_t QuicRWer::mem_usage() {
    return QuicBase::mem_usage() + sizeof(*this);
}

QuicMer::QuicMer(SSL_CTX *ctx, const Addr& src, const Addr& dst,
                 std::shared_ptr<IMemRWerCallback> _cb):
        QuicBase(ctx), MemRWer(src, dst, std::move(_cb))
{
}

size_t QuicMer::getWritableSize() {
    if(auto cb = _callback.lock(); cb) {
        return cb->cap_cb();
    }
    return 0;
}

ssize_t QuicMer::writem(const struct iovec *iov, int iovcnt) {
    if(_callback.expired()) {
        LOGE("callback expired, cannot write data\n");
        return -1;
    }
    auto write_cb = _callback.lock()->write_data;
    for (int i = 0; i < iovcnt; i++) {
        if(write_cb(Buffer{iov[i].iov_base, (size_t)iov[i].iov_len}) < 0){
            return i;
        }
    }
    return iovcnt;
}

void QuicMer::onConnected() {
    connected({});
}

void QuicMer::onError(int type, int code) {
    if (type == PROTOCOL_ERR && code == QUIC_CONNECTION_CLOSED) {
        if(auto cb = callback.lock(); cb) {
            cb->closeCB();
        }
    } else {
        stats = RWerStats::Error;
        if(auto cb = callback.lock(); cb) {
            cb->errorCB(type, code);
        }
    }
}

size_t QuicMer::onRead(Buffer&& bb) {
    assert(!(flags & RWER_READING));
    flags |= RWER_READING;
    defer([this]{ flags &= ~RWER_READING;});
    if(auto cb = callback.lock(); cb) {
        return cb->readCB(std::move(bb));
    }
    return 0;
}

void QuicMer::onDatagram(Buffer&& bb) {
    if(auto cb = std::dynamic_pointer_cast<IQuicCallback>(callback.lock()); cb) {
        cb->datagramCB(std::move(bb));
    }
}

void QuicMer::onWrite(uint64_t id) {
    if(auto cb = callback.lock(); cb) {
        cb->writeCB(id);
    }
}


void QuicMer::onReset(uint64_t id, uint32_t error) {
    if(auto cb = std::dynamic_pointer_cast<IQuicCallback>(callback.lock()); cb) {
        cb->resetCB(id, error);
    }
}

void QuicMer::defaultHE(RW_EVENT events) {
    if (!!(events & RW_EVENT::ERROR)) {
        ErrorHE(SOCKET_ERR, checkSocket(__PRETTY_FUNCTION__));
        return;
    }
    setEvents(RW_EVENT::NONE);
}

void QuicMer::push_data(Buffer&& bb) {
    if(flags & RWER_CLOSING){
        return;
    }
    if(bb.len) {
        received_packets++;
    }
    walkPacket(std::move(bb));
    if(!isClosing) {
        sinkData(0);
    }
    bb.len = 0;
}

void QuicMer::Send(Buffer&& bb) {
    if(stats == RWerStats::Error){
        return;
    }
    sendData(std::move(bb));
}

bool QuicMer::IsConnected() {
    return sslStats == SslStats::Established;
}

void QuicMer::ConsumeRData(uint64_t id) {
    if (stats == RWerStats::Error) {
        return;
    }
    sinkData(id);
}

size_t QuicMer::rlength(uint64_t id) {
    return QuicBase::rlength(id);
}

void QuicMer::Unblock(uint64_t id) {
    if(auto cb = _callback.lock(); cb) {
        cb->read_cb(id);
    }
    if ((flags & (RWER_READING | RWER_CLOSING)) || stats != RWerStats::Connected) {
        return;
    }
    if (rlength(id) > 0) {
        ConsumeRData(id);
    }
}

void QuicMer::Close() {
    if (flags & RWER_CLOSING) {
        return;
    }
    flags |= RWER_CLOSING;
    if(getFd() >= 0) {
        handleEvent = (void (Ep::*)(RW_EVENT)) &QuicMer::closeHE;
        setEvents(RW_EVENT::READ);
        close(QUIC_APPLICATION_ERROR);
    } else {
        //只有一种情况会走到这里，就是对端发送了ABORT信号断开了连接
        if(auto cb = callback.lock(); cb) {
            cb->closeCB();
        }
    }
}

void QuicMer::dump_status(Dumper dp, void *param) {
    dp(param, "Quic <%d> (%s), stats: %d, flags: 0x%04x,  event: %s\n",
        getFd(), dumpAddr(getSrc()).c_str(), (int)stats, flags, events_string[(int)getEvents()]);
    return dump(dp, param);
}

NetStat QuicMer::getNetStat() {
    return netStat();
}

size_t QuicMer::mem_usage() {
    return QuicBase::mem_usage() + sizeof(*this);
}
