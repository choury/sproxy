//
// Created by choury on 2021/8/5.
//

// For http3 draft-34

#ifndef SPROXY_HTTP3_H
#define SPROXY_HTTP3_H

#include "prot/http/http_header.h"
#include "qpach.h"
#include "hook/reflect.h"

#include <unordered_map>

//Frame Type	                Value	Specification
#define HTTP3_STREAM_DATA	        0x0	//Section 7.2.1
#define HTTP3_STREAM_HEADERS	    0x1	//Section 7.2.2
//#define HTTP3_STREAM_Reserved	    0x2	//N/A
#define HTTP3_STREAM_CANCEL_PUSH	0x3	//Section 7.2.3
#define HTTP3_STREAM_SETTINGS	    0x4	//Section 7.2.4
#define HTTP3_STREAM_PUSH_PROMISE	0x5	//Section 7.2.5
//#define HTTP3_STREAM_Reserved	    0x6	//N/A
#define HTTP3_STREAM_GOAWAY	        0x7	//Section 7.2.6
//#define HTTP3_STREAM_Reserved	    0x8	//N/A
//#define HTTP3_STREAM_Reserved	    0x9	//N/A
#define HTTP3_STREAM_MAX_PUSH_ID	0xd	//Section 7.2.7

// HTTP/3 DATA 帧头最大字节数: 1 字节 type + 最多 8 字节 varint 长度
constexpr ssize_t HTTP3_DATA_HEADER_MAX = 9;


/*Setting Name	Value	Specification	Default
Reserved	    0x0	    N/A	N/A
Reserved	    0x2	    N/A	N/A
Reserved	    0x3	    N/A	N/A
Reserved	    0x4	    N/A	N/A
Reserved	    0x5	    N/A	N/A */
#define HTTP3_SETTING_MAX_FIELD_SECTION_SIZE    0x6	//Section 7.2.4.1	Unlimited
#define HTTP3_SETTING_ENABLE_CONNECT_PROTOCOL   0x8 //rfc9220
#define HTTP3_SETTING_H3_DATAGRAM              0x33 //rfc9297

//Name	                                    Value	Description	Specification
#define HTTP3_ERR_NO_ERROR	                0x100	//No error	Section 8.1
#define HTTP3_ERR_GENERAL_PROTOCOL_ERROR	0x101	//General protocol error	Section 8.1
#define HTTP3_ERR_INTERNAL_ERROR	        0x102	//Internal error	Section 8.1
#define HTTP3_ERR_STREAM_CREATION_ERROR	    0x103	//Stream creation error	Section 8.1
#define HTTP3_ERR_CLOSED_CRITICAL_STREAM	0x104	//Critical stream was closed	Section 8.1
#define HTTP3_ERR_FRAME_UNEXPECTED	        0x105	//Frame not permitted in the current state	Section 8.1
#define HTTP3_ERR_FRAME_ERROR	            0x106	//Frame violated layout or size rules	Section 8.1
#define HTTP3_ERR_EXCESSIVE_LOAD	        0x107	//Peer generating excessive load	Section 8.1
#define HTTP3_ERR_ID_ERROR	                0x108	//An identifier was used incorrectly	Section 8.1
#define HTTP3_ERR_SETTINGS_ERROR	        0x109	//SETTINGS frame contained invalid values	Section 8.1
#define HTTP3_ERR_MISSING_SETTINGS	        0x10a	//No SETTINGS frame received	Section 8.1
#define HTTP3_ERR_REQUEST_REJECTED	        0x10b	//Request not processed	Section 8.1
#define HTTP3_ERR_REQUEST_CANCELLED	        0x10c	//Data no longer needed	Section 8.1
#define HTTP3_ERR_REQUEST_INCOMPLETE	    0x10d	//Stream terminated early	Section 8.1
#define HTTP3_ERR_MESSAGE_ERROR	            0x10e	//Malformed message	Section 8.1
#define HTTP3_ERR_CONNECT_ERROR	            0x10f	//TCP reset or error on CONNECT request	Section 8.1
#define HTTP3_ERR_VERSION_FALLBACK	        0x110	//Retry over HTTP/1.1	Section 8.1
#define HTTP3_ERR_DATAGRAM_ERROR            0x033   //HTTP Datagram processing error	rfc9297


//Stream Type	                    Value	Specification	Sender
#define HTTP3_STREAM_TYPE_CONTROL	0x00	//Section 6.2.1	Both
#define HTTP3_STREAM_TYPE_PUSH  	0x01	//Section 4.4	Server

class Http3Base : public virtual HookReflectable {
protected:
#define HTTP3_FLAG_INITED    (1u << 0u)
#define HTTP3_FLAG_GOAWAYED  (1u << 1u)
#define HTTP3_FLAG_ERROR     (1u << 2u)
#define HTTP3_FLAG_CLEANNING (1u << 3u)
#define HTTP3_FLAG_ENABLE_PROTOCOL (1u << 4u)
#define HTTP3_FLAG_H3_DATAGRAM     (1u << 5u)
    uint32_t http3_flag = 0;
    // these ids are ubi stream, can not be 0, so use it as not inited.
    uint64_t ctrlid_local = 0, ctrlid_remote = 0;
    uint64_t qpackeid_local = 0, qpackeid_remote = 0;
    uint64_t qpackdid_local = 0, qpackdid_remote = 0;


    Qpack_encoder qpack_encoder;
    Qpack_decoder qpack_decoder;
    // remaining bytes of current DATA frame per stream
    std::unordered_map<uint64_t, uint64_t> data_remain;
    std::unordered_map<uint64_t, uint64_t> push_streams;  //push stream id -> Push ID，值UINT64_MAX表示响应头已交付或已被CANCEL_PUSH取消
    int64_t max_push_id = -1;           //收到的对端授权上限
    int64_t sent_max_push_id = -1;      //本端发出的授权上限
    uint64_t next_push_id = 0;          //发送侧下一个可用的Push ID，仅push发送方使用，按发送顺序严格递增
    bool ctrl_settings_recv = false;    //控制流首帧必须为SETTINGS(§6.2.1)
    size_t Http3_Proc(Buffer& bb);
    //Http3_Proc按流类别分派到以下处理函数，均返回本次消费的字节数，0表示数据不完整或已出错
    size_t CtrlStreamProc(Buffer& bb);     //对端控制流
    size_t PushStreamProc(Buffer& bb);     //push流
    size_t RequestStreamProc(Buffer& bb);  //双向请求流
    size_t UniStreamProc(Buffer& bb);      //未登记的单向流，解析流类型
    void Datagram_Proc(Buffer&& bb);

    virtual void HeadersProc(uint64_t id, const uchar *header, size_t len) = 0;
    virtual void SettingsProc(const uchar *header, size_t len);
    virtual void GoawayProc(uint64_t id);
    virtual void PushProc(uint64_t pushid, std::shared_ptr<HttpReqHeader> req) = 0;
    virtual void PushResProc(uint64_t, std::shared_ptr<HttpResHeader>) = 0;
    virtual void MaxPushIdProc(uint64_t) = 0;
    //返回已消费的字节数，<0 表示bb保持原样未动
    virtual ssize_t DataProc(Buffer& bb) = 0;
    virtual void DatagramProc(Buffer&& bb) = 0;
    virtual void ErrProc(int errcode) = 0;
    virtual void Reset(uint64_t id, uint32_t code) = 0;


    void Goaway(uint64_t lastid);
    virtual uint64_t CreateUbiStream() = 0;
    virtual uint64_t CreateBiStream() = 0;
    virtual void SendData(Buffer&& bb) = 0;
    virtual void SendDatagram(Buffer&& bb) = 0;
    virtual void PushData(Buffer&& bb);
    virtual void PushDatagram(Buffer&& bb);

public:
    Http3Base();
    ~Http3Base() = default;
    void Init();

    void reflect(IVisitor& v) override {
        reflect_all(http3_flag,
                    ctrlid_local,
                    ctrlid_remote,
                    qpackeid_local,
                    qpackeid_remote,
                    qpackdid_local,
                    qpackdid_remote);
    }
};

class Http3Requster:public Http3Base{
private:
    virtual void MaxPushIdProc(uint64_t) override final {
        ErrProc(HTTP3_ERR_FRAME_UNEXPECTED);
    }
protected:
    virtual void HeadersProc(uint64_t id, const uchar* header, size_t len) override;
    virtual void ResProc(uint64_t id, std::shared_ptr<HttpResHeader> res) = 0;
    void SendMaxPushId(uint64_t maxid);
    virtual void PushProc(uint64_t, std::shared_ptr<HttpReqHeader>) override {}
    virtual void PushResProc(uint64_t, std::shared_ptr<HttpResHeader>) override {}
public:
    using Http3Base::Http3Base;

    void reflect(IVisitor& v) override {
        Http3Base::reflect(v);
    }
};

class Http3Responser: public Http3Base {
private:
    virtual void PushProc(uint64_t, std::shared_ptr<HttpReqHeader>) override final {}
    virtual void PushResProc(uint64_t, std::shared_ptr<HttpResHeader>) override final {}
protected:
    virtual void HeadersProc(uint64_t id, const uchar* header, size_t len) override;
    virtual void ReqProc(uint64_t id, std::shared_ptr<HttpReqHeader> res) = 0;
    virtual void MaxPushIdProc(uint64_t) override {};
    uint64_t PushPromise(uint64_t id, std::shared_ptr<HttpReqHeader> req);
public:
    using Http3Base::Http3Base;

    void reflect(IVisitor& v) override {
        Http3Base::reflect(v);
    }
};

#endif //SPROXY_HTTP3_H
