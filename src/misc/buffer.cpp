//
// Created by choury on 2022/4/26.
//
#include "buffer.h"
#include "common/common.h"

#include <string>

Buffer::Buffer(size_t cap, uint64_t id):
        mem(buf_alloc(cap + PRIOR_HEAD)), off(PRIOR_HEAD), id(id), cap(cap + PRIOR_HEAD)
{
    assert(this->mem != nullptr);
}


Buffer::Buffer(const void* data, size_t len, uint64_t id):
        mem(buf_alloc(len + PRIOR_HEAD)), off(PRIOR_HEAD), id(id), len(len), cap(len + PRIOR_HEAD)
{
    memcpy((char*)mem + PRIOR_HEAD, data, len);
}

Buffer::Buffer(Block&& data, size_t len, uint64_t id):
        mem(data.base.release()), off(data.off), id(id), len(len), cap(len + data.off)
{
    assert(this->mem != nullptr);
}

Buffer::Buffer(std::nullptr_t, uint64_t id): id(id){
}

Buffer::Buffer(Buffer&& b) noexcept{
    assert(b.mem != nullptr || b.len == 0);
    id = b.id;
    len = b.len;
    cap = b.cap;
    off = b.off;
    mem = b.mem;
    b.mem = nullptr;
    b.cap = 0;
    b.len = 0;
    b.off = 0;
}

Buffer::Buffer(const Buffer& b) noexcept:
        mem(b.mem), off(b.off), id(b.id), len(b.len), cap(b.cap)
{
    if(mem){
        addref();
    }
}

Buffer& Buffer::operator=(Buffer&& b) noexcept{
    assert(b.mem != nullptr || b.len == 0);
    if(this != &b){
        release();
        id = b.id;
        len = b.len;
        cap = b.cap;
        off = b.off;
        mem = b.mem;
        b.mem = nullptr;
        b.cap = 0;
        b.len = 0;
        b.off = 0;
    }
    return *this;
}

Buffer::~Buffer(){
    release();
}

void Buffer::reserve(int p){
    if(p == 0) {
        return;
    }
    assert((int)len - p >= 0);
    len -= p;
    if(mem == nullptr) {
        assert(cap == 0);
        cap = len + PRIOR_HEAD;
        mem = buf_alloc(cap);
        off = PRIOR_HEAD;
        return;
    }
    if(off + p < 0) {
        //头部预留空间不足，重新分配并把旧数据后移，避免向前越界
        off_t data_off = (off_t)PRIOR_HEAD - p; //p < 0，旧数据在新空间中的偏移
        cap = len + PRIOR_HEAD;
        auto new_mem = buf_alloc(cap);
        memcpy((char*)new_mem + data_off, (char*)mem + off, len + p);
        release(); //共享时旧块仍由其他引用者持有
        mem = new_mem;
        off = PRIOR_HEAD;
        return;
    }
    off += p;
}

size_t Buffer::truncate(size_t left) {
    size_t origin = len;
    if(mem) {
        if(off + left <= cap) {
            len = left;
            return origin;
        }
        off_t new_offset = std::max(off, (off_t)PRIOR_HEAD);
        cap = left + new_offset;
        auto new_mem = buf_alloc(cap);
        memcpy((char*)new_mem + new_offset, (char*)mem + off, len);
        release();
        mem = new_mem;
        off = new_offset;
    } else {
        assert(len == 0 && cap == 0);
        cap = left + PRIOR_HEAD;
        mem = buf_alloc(cap);
        off = PRIOR_HEAD;
    }
    len = left;
    return origin;
}

const void* Buffer::data() const{
    if(mem == nullptr) {
        assert(len == 0 && cap == 0);
        return nullptr;
    }
    return (char*)mem + off;
}

void* Buffer::mutable_data() {
    if(mem == nullptr) {
        assert(len == 0 && cap == 0 && off == 0);
        return nullptr;
    }else if(buf_refhead(mem)->refs.load(std::memory_order_acquire) > 1) {
        cap = len + off;
        auto new_mem = buf_alloc(cap);
        memcpy((char*)new_mem + off, (char*)mem + off, len);
        LOGD(DRWER, "split buffer: %p -> %p: %zd\n", mem, new_mem, len);
        release();
        mem = new_mem;
    }
    return (char*)mem + off;
}

size_t Buffer::refs() const {
    if(mem) {
        return buf_refhead(mem)->refs.load(std::memory_order_acquire);
    }
    return 0;
}

size_t Buffer::room() const {
    if(mem == nullptr || buf_refhead(mem)->refs.load(std::memory_order_acquire) > 1) {
        return 0;
    }
    size_t used = (size_t)off + len;
    return used < cap ? cap - used : 0;
}

size_t CBuffer::length() const{
    return total_len;
}

size_t CBuffer::cap() const{
    return MAX_BUF_LEN - total_len;
}

size_t CBuffer::mem_usage() const{
    size_t usage = 0;
    for(const auto& buf : buffers){
        usage += buf.cap;
    }
    return usage;
}

bool CBuffer::empty() const{
    return buffers.empty();
}

//超过MAX_BUF_LEN返回-1
ssize_t CBuffer::put(Buffer&& bb) {
    if(total_len + bb.len > MAX_BUF_LEN){
        return -1;
    }

    total_len += bb.len;
    buffers.push_back(std::move(bb));
    return (ssize_t)total_len;
}

std::span<char> CBuffer::tailRoom(uint64_t id) {
    if(buffers.empty()){
        return {};
    }
    Buffer& back = buffers.back();
    if(back.id != id){
        return {};
    }
    size_t room = back.room();
    if(room == 0){
        return {};
    }
    return {(char*)back.data() + back.len, room};
}

void CBuffer::tailPush(size_t l) {
    assert(!buffers.empty());
    assert(total_len + l <= MAX_BUF_LEN);
    Buffer& back = buffers.back();
    assert(l <= back.room());
    back.len += l;
    total_len += l;
}

Buffer CBuffer::get(){
    if(buffers.empty()){
        return Buffer{nullptr};
    }

    if(buffers.size() == 1){
        return buffers.front();
    }

    if(buffers.front().len == 0){
        return Buffer{nullptr, buffers.front().id};
    }

    uint64_t current_id = buffers.front().id;
    size_t concat_len = 0;
    size_t merge_count = 0;

    for(const auto& buf : buffers){
        if(merge_count > 0 && (buf.len == 0 || buf.id != current_id)){
            break;
        }
        concat_len += buf.len;
        merge_count++;
    }

    if(merge_count == 1){
        return buffers.front();
    }

    Buffer result{concat_len, current_id};
    char* dst = (char*)result.mutable_data();
    size_t pos = 0;
    for(size_t i = 0; i < merge_count; i++){
        const auto& buf = buffers[i];
        memcpy(dst + pos, buf.data(), buf.len);
        pos += buf.len;
    }
    result.truncate(concat_len);
    buffers.erase(buffers.begin(), buffers.begin() + merge_count);
    buffers.push_front(std::move(result));
    return buffers.front();
}

const std::deque<Buffer>& CBuffer::data() const {
    return buffers;
}

std::set<uint64_t> CBuffer::consume(size_t l){
    assert(l <= total_len);
    total_len -= l;

    std::set<uint64_t> ids;
    while(!buffers.empty() && buffers.front().len == 0) {
        ids.emplace(buffers.front().id);
        buffers.pop_front();
    }
    size_t remaining = l;
    while(remaining > 0 && !buffers.empty()){
        Buffer& front = buffers.front();
        ids.emplace(front.id);
        if(front.len <= remaining){
            remaining -= front.len;
            buffers.pop_front();
        }else{
            front.reserve((int)remaining);
            break;
        }
    }
    return ids;
}

size_t EBuffer::left() const{
    uint32_t start = ranges[0].start % capacity;
    uint32_t finish = ranges[0].end % capacity;
    if(finish > start || ranges[0].start == ranges[0].end){
        return capacity - finish;
    }
    return start - finish;
}

size_t EBuffer::length() const {
    return ranges.back().end - ranges[0].start;
}

size_t EBuffer::cap() const{
    return capacity - length();
}

void EBuffer::append(size_t l){
    ranges.back().end += l;
    assert(length() <= capacity);
}

void EBuffer::expand(size_t newsize) {
    uint32_t start = ranges[0].start % capacity;
    uint32_t finish = ranges.back().end % capacity;

    auto len = length();
    char *newcontent = new char[newsize];
    if(finish > start){
        put(newcontent, ranges[0].start, newsize, content + start, len);
    }else if(len > 0){
        size_t l = capacity - start;
        put(newcontent, ranges[0].start, newsize, content + start, l);
        put(newcontent, ranges[0].start + l, newsize, content, finish);
    }

    delete[] content;
    content = newcontent;
    capacity = newsize;
}

size_t EBuffer::put(void* dst, size_t pos, size_t size, const void* data, size_t dsize){
    if(dsize == 0){
        return pos;
    }
    assert(dsize <= size);
    uint32_t start = pos  % size;
    uint32_t finish = (pos +  dsize) % size;
    if(finish > start){
        memcpy((char*)dst + start, data, dsize);
    }else{
        size_t l = size - start;
        memcpy((char*)dst + start, data, l);
        memcpy(dst, (const char*)data + l, finish);
    }
    return pos + dsize;
}

ssize_t EBuffer::put(const void *data, size_t sizeofdata) {
    return put_at(ranges.back().end, data, sizeofdata);
}

ssize_t EBuffer::put_at(size_t pos, const void *data, size_t sizeofdata) {
    if(sizeofdata == 0) {
        return length();
    }

    // 检查是否会超出最大缓冲区大小
    size_t end_pos = pos + sizeofdata;
    if(end_pos > MAX_BUF_LEN + ranges[0].start) {
        return -1;
    }

    // 如果put_at的位置在当前偏移量之前，只处理重叠部分
    size_t effective_start = std::max(pos, ranges[0].start);
    if(effective_start >= end_pos) {
        // 没有有效数据需要写入
        return length();
    }

    // 计算需要的缓冲区大小
    size_t needed_size = end_pos - ranges[0].start;
    if(needed_size >= capacity) {
        size_t new_size = capacity;
        while(new_size <= needed_size && new_size < MAX_BUF_LEN) {
            new_size *= 2;
        }
        if(new_size > MAX_BUF_LEN) {
            new_size = MAX_BUF_LEN;
        }
        expand(new_size);
    }

    // 写入数据，但只写入有效范围内的数据
    size_t data_offset = effective_start - pos;
    size_t effective_size = end_pos - effective_start;
    put(content, effective_start, capacity, (const char*)data + data_offset, effective_size);

    // 合并数据范围
    merge_ranges(effective_start, end_pos);
    return length();
}

void EBuffer::merge_ranges(size_t start, size_t end) {
    if(start >= end) {
        return;
    }

    DataRange new_range(start, end);

    // 找到需要合并的范围
    std::vector<DataRange> merged;
    bool inserted = false;

    for(const auto& range : ranges) {
        if(range.end < start) {
            // 在新范围之前，直接添加
            merged.push_back(range);
        } else if(range.start > end) {
            // 在新范围之后
            if(!inserted) {
                merged.push_back(new_range);
                inserted = true;
            }
            merged.push_back(range);
        } else {
            // 有重叠或相邻，需要合并
            new_range.start = std::min(new_range.start, range.start);
            new_range.end = std::max(new_range.end, range.end);
        }
    }

    if(!inserted) {
        merged.push_back(new_range);
    }
    ranges = std::move(merged);
}

// 只获取从头开始的连续数据
Buffer EBuffer::get(size_t request_len) {
    return get_at(ranges[0].start, request_len);
}

Buffer EBuffer::get_at(size_t pos, size_t len) {
    if(len == 0) {
        return Buffer{nullptr};
    }

    // 检查连续数据的长度，只返回实际有数据的部分
    size_t continuous_len = continuous_length_at(pos);
    size_t actual_len = std::min(len, continuous_len);
    if(actual_len == 0) {
        return Buffer{nullptr};
    }

    uint32_t start = pos % capacity;
    uint32_t finish = (pos + actual_len) % capacity;

    if(finish > start){
        return Buffer{content + start, actual_len};
    }
    Buffer bb{actual_len};
    size_t l = capacity - start;
    memcpy(bb.mutable_data(), content + start, l);
    memcpy((char*)bb.mutable_data() + l, content, finish);
    bb.truncate(actual_len);
    return bb;
}

void EBuffer::consume(size_t l){
    if(l == 0) {
        return;
    }
    size_t new_offset = ranges[0].start + l;

    // 更新 ranges，删除已经被消费的部分
    std::vector<DataRange> new_ranges;
    for(const auto& range : ranges) {
        if(range.end <= new_offset) {
            // 这个范围完全被消费了
            continue;
        }
        if(range.start < new_offset) {
            // 这个范围部分被消费了
            if(new_offset < range.end) {
                new_ranges.emplace_back(new_offset, range.end);
            }
        } else {
            // 这个范围完全保留
            new_ranges.push_back(range);
        }
    }

    // 如果没有剩余数据，或者第一个范围不是从new_offset开始，添加空范围来维护偏移量
    if(new_ranges.empty() || new_ranges[0].start != new_offset) {
        new_ranges.insert(new_ranges.begin(), DataRange(new_offset, new_offset));
    }
    ranges = std::move(new_ranges);
}

char* EBuffer::end(){
    return content + ranges.back().end % capacity;
}

const std::vector<DataRange>& EBuffer::get_ranges() const {
    return ranges;
}

size_t EBuffer::continuous_length() const {
    return ranges[0].end - ranges[0].start;
}

size_t EBuffer::continuous_length_at(size_t pos) const {
    for(const auto& range : ranges) {
        if(pos >= range.start && pos < range.end) {
            return range.end - pos;
        }
    }
    return 0;
}

#include "util.h"
std::string dumpAddr(const Addr& addr) {
    return dumpAddr(&addr);
}
