#include "http.h"
#include "misc/util.h"
#include "misc/buffer.h"
#include "misc/config.h"

#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <assert.h>
#include <time.h>

#include <list>

static size_t hextoint(const char* str){
    size_t size = 0;
    for(; *str ; str++){
        if(*str >= '0' && *str <= '9'){
            size *= 16;
            size += *str - '0';
        }else if(*str >= 'a' && *str <= 'f'){
            size *= 16;
            size += *str - 'a' + 10;
        }else if(*str >= 'A' && *str <= 'F'){
            size *= 16;
            size += *str - 'A' + 10;
        }else{
            break;
        }
    }
    return size;
}

bool HttpBase::ChunkLProc(Buffer& bb) {
    if (const char* headerend = strnstr((const char*)bb.data(), CRLF, bb.len)) {
        headerend += strlen(CRLF);
        size_t headerlen = headerend - (const char*)bb.data();
        http_expectlen = hextoint((const char*)bb.data());
        if (!http_expectlen) {
            http_flag |= HTTP_CHUNK_END_F;
        }
        Http_Proc = &HttpBase::ChunkBProc;
        bb.reserve(headerlen);
        return true;
    } else {
        return false;
    }
}

bool HttpBase::ChunkBProc(Buffer& bb) {
    if (http_expectlen == 0) {
        if (bb.len < strlen(CRLF)) {
            return false;
        }
        if(memcmp(bb.data(), CRLF, strlen(CRLF)) != 0) {
            LOGD(DHTTP, "buffer: %X %X\n", ((char*)bb.data())[0], ((char*)bb.data())[1]);
            ErrProc(bb.id);
            return false;
        }
        if(http_flag & HTTP_CHUNK_END_F){
            http_flag &= ~HTTP_CHUNK_END_F;
            Http_Proc = &HttpBase::HeaderProc;
            EndProc(bb.id);
        }else{
            Http_Proc = &HttpBase::ChunkLProc;
        }
        bb.reserve(strlen(CRLF));
        return true;
    } else {
        if (bb.len == 0) {
            return false;
        }
        if(http_expectlen < bb.len) {
            auto cbb = bb;
            cbb.truncate(http_expectlen);
            ssize_t ret = DataProc(cbb);
            if (ret < 0) {
                return false;
            }
            http_expectlen -= ret;
            bb.reserve(ret);
        }else {
            ssize_t ret = DataProc(bb);
            if (ret < 0) {
                return false;
            }
            http_expectlen -= ret;
        }
        return true;
    }
}

bool HttpBase::FixLenProc(Buffer& bb) {
    if (bb.len == 0) {
        return false;
    }
    if(http_expectlen < bb.len) {
        auto cbb = bb;
        cbb.truncate(http_expectlen);
        ssize_t ret = DataProc(cbb);
        if (ret < 0) {
            return false;
        }
        http_expectlen -= ret;
        bb.reserve(ret);
    } else {
        ssize_t ret = DataProc(bb);
        if (ret < 0) {
            return false;
        }
        http_expectlen -= ret;
    }
    if (http_expectlen == 0) {
        Http_Proc = &HttpBase::HeaderProc;
        EndProc(bb.id);
    }
    return true;
}

bool HttpBase::AlwaysProc(Buffer& bb) {
    if (bb.len == 0) {
        return false;
    }
    return DataProc(bb) > 0;
}

bool HttpResponser::HeaderProc(Buffer& bb) {
    if (const char* headerend = strnstr((const char*)bb.data(), CRLF CRLF, bb.len)) {
        headerend += strlen(CRLF CRLF);
        size_t headerlen = headerend - (const char*)bb.data();
        std::shared_ptr<HttpReqHeader> req = UnpackHttpReq(bb.data(), headerlen);
        if(req == nullptr){
            ErrProc(bb.id);
            return false;
        }
        if(req->no_body()){
            http_flag |= HTTP_IGNORE_BODY_F;
        }else if(req->has("Transfer-Encoding")) {
            Http_Proc = &HttpResponser::ChunkLProc;
            req->del("Content-Length");
        }else if (req->has("Content-Length")){
            Http_Proc = &HttpResponser::FixLenProc;
            http_expectlen = strtoull(req->get("Content-Length"), nullptr, 10);
        }else {
            Http_Proc = &HttpResponser::AlwaysProc;
        }
        if(!ReqProc(bb.id, req)){
            ErrProc(bb.id);
            return false;
        }
        if(http_flag & HTTP_IGNORE_BODY_F){
            http_flag &= ~HTTP_IGNORE_BODY_F;
            Http_Proc = (bool (HttpBase::*)(Buffer&))&HttpResponser::HeaderProc;
            if(!(http_flag & HTTP_STOP_READ_F)){
                EndProc(bb.id);
            }
        }
        bb.reserve(headerlen);
        return !(http_flag & HTTP_STOP_READ_F);
    } else {
        if(bb.len > HTTP_HEADER_LIMIT){
            LOGE("ERROR http request header too large: %zu/%d\n", bb.len, HTTP_HEADER_LIMIT);
            ErrProc(bb.id);
        }
        return false;
    }
}


bool HttpRequester::HeaderProc(Buffer& bb) {
    if (const char* headerend = strnstr((const char*)bb.data(), CRLF CRLF, bb.len)) {
        headerend += strlen(CRLF CRLF);
        size_t headerlen = headerend - (const char*)bb.data();
        std::shared_ptr<HttpResHeader> res = UnpackHttpRes(bb.data(), headerlen);
        if(res == nullptr){
            ErrProc(bb.id);
            return false;
        }
        if(res->no_body()){
            http_flag |= HTTP_IGNORE_BODY_F;
        }else if(res->status[0] == '1') {
            http_flag |= HTTP_STATUS_1XX;
        }else if(res->has("Transfer-Encoding")) {
            Http_Proc = &HttpRequester::ChunkLProc;
            res->del("Content-Length");
        }else if(res->has("Content-Length")) {
            Http_Proc = &HttpRequester::FixLenProc;
            http_expectlen = strtoull(res->get("Content-Length"), nullptr, 10);
        }else{
            Http_Proc = &HttpRequester::AlwaysProc;
        }

        if(memcmp(res->status, "101", 3) == 0){
            //treat Switching Protocols as raw tcp
            http_flag &= ~HTTP_STATUS_1XX;
            Http_Proc = &HttpRequester::AlwaysProc;
        }
        if(!ResProc(bb.id, res)){
            ErrProc(bb.id);
            return false;
        }
        if (http_flag & HTTP_IGNORE_BODY_F) {
            http_flag &= ~HTTP_IGNORE_BODY_F;
            Http_Proc = (bool (HttpBase::*)(Buffer&))&HttpRequester::HeaderProc;
            EndProc(bb.id);
        }else if(http_flag & HTTP_STATUS_1XX){
            http_flag &= ~HTTP_STATUS_1XX;
            Http_Proc = (bool (HttpBase::*)(Buffer&))&HttpRequester::HeaderProc;
        }
        bb.reserve(headerlen);
        return true;
    } else {
        if(bb.len > HTTP_HEADER_LIMIT){
            LOGE("ERROR http response header too large: %zu/%d\n", bb.len, HTTP_HEADER_LIMIT);
            ErrProc(bb.id);
        }
        return false;
    }
}

static bool has_header_token(const HeaderMap& headers, const char* name, const char* token) {
    size_t tlen = strlen(token);
    for (auto [it, end] = headers.equal_range(name); it != end; ++it) {
        const char* p = it->second.c_str();
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == ',') p++;
            const char* q = p;
            while (*q && *q != ',') q++;
            const char* e = q;
            while (e > p && (e[-1] == ' ' || e[-1] == '\t')) e--;
            if ((size_t)(e - p) == tlen && strncasecmp(p, token, tlen) == 0) return true;
            p = q;
        }
    }
    return false;
}

std::shared_ptr<HttpReqHeader> UnpackHttpReq(const void* header, size_t len){
    if(header == nullptr){
        return nullptr;
    }
    if(len == 0) len = strlen((char*)header);
    std::string httpheader((const char*)header, len);
    *(strstr(&httpheader[0], CRLF CRLF) + strlen(CRLF)) = 0;

    HeaderMap headers;
    for (char* str = strstr(&httpheader[0], CRLF) + strlen(CRLF); ; str = nullptr) {
        char* p = strtok(str, CRLF);

        if (p == nullptr)
            break;

        const char* sp = strpbrk(p, ":");
        if (sp == nullptr) {
            //tolerate malformed header here for obfuscation
            continue;
        }
        std::string name = std::string(p, sp-p);
        headers.emplace(name, ltrim(std::string(sp + 1)));
    }

    char method[20] = {0};
    char version[20] = {0};
    std::string url, path;
    url.resize(URLLIMIT);
    path.resize(URLLIMIT);
    sscanf(httpheader.c_str(), "%19s%*[ ]%8192[^" CRLF " ]%*[ ]%19[^" CRLF " ]", method, &url[0], version);
    headers.emplace(":method", method);

    Addr dest{};
    if (splitAddr(url.c_str(), &dest, &path[0])) {
        LOGE("wrong url format:%s\n", url.c_str());
        return nullptr;
    }
    headers.emplace(":path", path.c_str());
    if(dest.scheme[0]){
        headers.emplace(":scheme", dest.scheme);
    }
    if(dest.hostname[0]){
        headers.emplace(":authority", dumpAuthority(&dest));
    }else if(headers.count("Host")){
        headers.emplace(":authority", headers.find("Host")->second);
    }
    headers.erase("Host");
    if (headers.count("Protocol")) {
        headers.emplace(":protocol", headers.find("Protocol")->second);
        headers.erase("Protocol");
    }
    if (headers.count("Upgrade") && headers.find("Upgrade")->second == "websocket") {
        headers.emplace(":protocol", "websocket");
        if(headers.count("Sec-WebSocket-Key") == 0) {
            //从http2/http3 转过来的websocket请求没有 Sec-WebSocket-Key，但是http1 需要有
            char nonce[16];
            for(int i = 0; i < 16; i++){
                nonce[i] = rand() % 256;
            }
            char key[25];
            Base64Encode(nonce, 16, key);
            headers.emplace("Sec-WebSocket-Key", key);
        }
    }
    if(auto te = headers.find("transfer-encoding"); te != headers.end()){
        //请求的TE必须是chunked(允许重复)
        std::string value;
        for(const auto& i: headers){
            if(strcasecmp(i.first.c_str(), "transfer-encoding") != 0) continue;
            if(!value.empty()) value += ",";
            value += i.second;
        }
        bool valid = !value.empty();
        size_t start = 0;
        while(valid && start <= value.size()){
            size_t pos = value.find(',', start);
            std::string token = value.substr(start, pos == std::string::npos ? std::string::npos : pos - start);
            size_t b = token.find_first_not_of(" \t");
            size_t e = token.find_last_not_of(" \t");
            if(b == std::string::npos || strcasecmp(token.substr(b, e - b + 1).c_str(), "chunked") != 0){
                valid = false;
                break;
            }
            if(pos == std::string::npos) break;
            start = pos + 1;
        }
        if(!valid){
            LOGE("wrong transfer-encoding: %s\n", value.c_str());
            return nullptr;
        }
    }
    bool close_conn = has_header_token(headers, "Connection", "close");
    if(!close_conn && strcasecmp(version, "HTTP/1.0") == 0){
        close_conn = !has_header_token(headers, "Connection", "keep-alive")
                     && !has_header_token(headers, "Proxy-Connection", "keep-alive");
    }
    headers.erase("Connection");
    auto req = HttpReqHeader::create(std::move(headers));
    if(req && close_conn && !req->ismethod("CONNECT") && strcmp(req->Dest.protocol, "websocket") != 0){
        req->set("Connection", "close");
    }
    return req;
}

std::shared_ptr<HttpResHeader> UnpackHttpRes(const void* header, size_t len) {
    if(header == nullptr){
        return nullptr;
    }
    if(len == 0) len = strlen((char*)header);
    std::string httpheader((const char*)header, len);

    *(strstr(&httpheader[0], CRLF CRLF) + strlen(CRLF)) = 0;

    char status[100] = {0};
    sscanf(httpheader.c_str(), "%*s%*[ ]%99[^\r\n]", status);

    HeaderMap headers;
    headers.emplace(":status", status);

    for (char* str = strstr(&httpheader[0], CRLF)+strlen(CRLF); ; str = nullptr) {
        char* p = strtok(str, CRLF);

        if (p == nullptr)
            break;

        char* sp = strpbrk(p, ":");
        if (sp == nullptr) {
            LOGE("wrong header format:%s\n", p);
            return nullptr;
        }
        std::string name = std::string(p, sp-p);
        std::string value = ltrim(std::string(sp + 1));
        headers.emplace(name, value);
    }
    headers.erase("Connection");
    return std::make_shared<HttpResHeader>(std::move(headers));
}

static std::string toUpHeader(const std::string &s){
    std::string str = s;
    str[0] = toupper(str[0]);
    for(size_t i = 0; i < str.length(); i++){
        if(str[i] == '-' && i != str.length() - 1){
            str[i+1] = toupper(str[i+1]);
        }
    }
    return str;
}

// snprintf 返回的是应写长度，直接累加会使 size-len 下溢导致越界写，这里逐段检查
static bool append_header(char* buff, size_t size, size_t* len, const char* fmt, ...) {
    if (*len >= size) {
        return false;
    }
    va_list ap;
    va_start(ap, fmt);
    int ret = vsnprintf(buff + *len, size - *len, fmt, ap);
    va_end(ap);
    if (ret < 0 || (size_t)ret >= size - *len) {
        return false;
    }
    *len += (size_t)ret;
    return true;
}

#define APPEND_HEADER(...) do{ \
    if(!append_header(buff, size, &len, __VA_ARGS__)) \
        return 0; \
}while(0)

size_t PackHttpReq(std::shared_ptr<const HttpReqHeader> req, void* data, size_t size){
    char *buff = (char*) data;
    std::list<std::string> AppendHeaders;
    char method[20];
    if(opt.alter_method){
        strcpy(method, "GET");
        AppendHeaders.push_back(std::string(AlterMethod)+": " + req->method);
    } else {
        strcpy(method, req->method);
    }
    size_t len = 0;
    if (strcmp(method, "CONNECT") == 0){
        assert(req->chain_proxy);
        APPEND_HEADER("%s %s:%d HTTP/1.1" CRLF, method, req->Dest.hostname, req->Dest.port);
    }else if(req->chain_proxy){
        APPEND_HEADER("%s %s HTTP/1.1" CRLF, method, req->geturl().c_str());
    }else{
        APPEND_HEADER("%s %s HTTP/1.1" CRLF, method, req->path);
    }

    if(!req->has("Host") && req->Dest.hostname[0]){
        APPEND_HEADER("Host: %s" CRLF, dumpAuthority(&req->Dest));
    }
    if(req->chain_proxy) {
        APPEND_HEADER("Protocol: %s" CRLF, req->Dest.protocol);
    }
    for (const auto& i : req->getall()) {
        if (i.first == "proxy-connection" || i.first == "connection" || i.first == "upgrade"){
            continue;
        }
        APPEND_HEADER("%s: %s" CRLF, toUpHeader(i.first).c_str(), i.second.c_str());
    }
    if(strcmp(req->Dest.protocol, "websocket") == 0){
        APPEND_HEADER("Upgrade: websocket" CRLF "Connection: Upgrade" CRLF);
        if(!req->has("Sec-WebSocket-Key")) {
            //从http2/http3 转过来的websocket请求没有 Sec-WebSocket-Key，但是http1 要求有
            char nonce[16];
            for(int i = 0; i < 16; i++){
                nonce[i] = rand() % 256;
            }
            char key[25];
            Base64Encode(nonce, 16, key);
            APPEND_HEADER("Sec-WebSocket-Key: %24s" CRLF, key);
        }
    }
    if(!req->cookies.empty()){
        std::string cookie_str;
        for(const auto& i : req->cookies){
            cookie_str += "; ";
            cookie_str += i;
        }
        APPEND_HEADER("Cookie: %s" CRLF, cookie_str.substr(2).c_str());
    }

    for(const auto& i: AppendHeaders){
        APPEND_HEADER("%s" CRLF, i.c_str());
    }

    APPEND_HEADER(CRLF);
    return len;
}

static const char* kHttpStatusStrings[] = {
#define STATUS_TO_PTR(code, reason) S##code,
    HTTP_STATUS_MAP(STATUS_TO_PTR)
#undef STATUS_TO_PTR
    nullptr
};

static const char* default_reason(const char* code) {
    for (const char** p = kHttpStatusStrings; *p; ++p) {
        if (memcmp(*p, code, 3) == 0) {
            const char* sp = strchr(*p, ' ');
            if (sp && sp[1]) {
                return sp + 1;
            }
            return nullptr;
        }
    }
    return nullptr;
}

size_t PackHttpRes(std::shared_ptr<const HttpResHeader> res, void* data, size_t size) {

    char* const buff = (char *)data;
    size_t len = 0;
    const char* status = res->status;
    char status_buff[120];
    const char* sp = strchr(status, ' ');
    if (sp == nullptr && strlen(status) == 3) {
        const char* reason = default_reason(status);
        if (reason) {
            snprintf(status_buff, sizeof(status_buff), "%.3s %s", status, reason);
        } else {
            snprintf(status_buff, sizeof(status_buff), "%.3s", status);
        }
        status = status_buff;
    }
    const bool ws101 = res->isWebsocket && memcmp(res->status, "101", 3) == 0;
    if(ws101 || !res->no_end() || res->has("Upgrade")){
        APPEND_HEADER("HTTP/1.1 %s" CRLF, status);
    }else {
        APPEND_HEADER("HTTP/1.0 %s" CRLF, status);
    }
    //RFC 9110 §6.6.1: 1xx 响应不得带 Date 头，其余响应缺少 Date 时统一补齐
    if(res->status[0] != '1' && !res->has("Date")) {
        char gmt[64];
        time_t now = time(nullptr);
        strftime(gmt, sizeof(gmt), "%a, %d %b %Y %H:%M:%S GMT", gmtime(&now));
        APPEND_HEADER("Date: %s" CRLF, gmt);
    }
    for (const auto& i : res->getall()) {
        if(i.first == "upgrade") {
            continue;
        }
        if(res->isTunnel && i.first == "transfer-encoding") {
            continue;
        }
        APPEND_HEADER("%s: %s" CRLF, toUpHeader(i.first).c_str(), i.second.c_str());
    }
    if(ws101) {
        if(!res->has("Sec-WebSocket-Accept")) {
            assert(res->websocketKey.length());
            std::string key = res->websocketKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
            char sha1[20];
            SHA1((const unsigned char*)key.c_str(), key.length(), (unsigned char*)sha1);
            char accept[30];
            Base64Encode(sha1, 20, accept);
            APPEND_HEADER("Sec-WebSocket-Accept: %s" CRLF, accept);
        }
        APPEND_HEADER("Upgrade: websocket" CRLF);
    }
    for (const auto& i : res->cookies) {
        APPEND_HEADER("Set-Cookie: %s" CRLF, i.c_str());
    }

    APPEND_HEADER(CRLF);
    return len;
}
