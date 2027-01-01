// ARM64Recomp runtime. Include this header in generated recompiled C++ output.
// MIT license.
#pragma once

#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#ifndef A64_HOT
#if defined(__GNUC__) || defined(__clang__)
#define A64_HOT __attribute__((hot))
#else
#define A64_HOT
#endif
#endif

namespace a64 {

#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
constexpr bool kLittleEndian = false;
#else
constexpr bool kLittleEndian = true;
#endif

constexpr uint32_t FLAG_N = 1u << 31;
constexpr uint32_t FLAG_Z = 1u << 30;
constexpr uint32_t FLAG_C = 1u << 29;
constexpr uint32_t FLAG_V = 1u << 28;

struct Context {
    uint64_t x[31];
    uint64_t v[32];   // FP/SIMD registers (low 64 bits)
    uint64_t vhi[32]; // SIMD registers (high 64 bits)
    uint64_t sp = 0;
    uint32_t flags = 0;
    uint64_t pc = 0;
    bool halted = false;
    int exit_code = 0;
    uint64_t tpidr = 0; // TPIDR_EL0 thread pointer
    uint64_t tpidrro = 0; // TPIDRRO_EL0 (read-only zero)
    uint64_t fpcr = 0;
    uint64_t fpsr = 0;
    uint64_t virtual_count = 0; // virtual counter for CNTVCT/CNTPCT

    // Small direct-mapped page cache for fast memory access.
    static constexpr unsigned PAGE_CACHE_SLOTS = 65536;
    uint64_t page_cache_base[PAGE_CACHE_SLOTS];
    uint8_t* page_cache_ptr[PAGE_CACHE_SLOTS];

    struct Page {
        uint8_t b[4096];
        Page() { std::memset(b, 0, sizeof(b)); }
    };
    std::unordered_map<uint64_t, std::unique_ptr<Page>> pages;

    uint64_t unsupported = 0;
    uint32_t logged = 0;
    uint32_t log_limit = 16;
    uint64_t heap_next = 0x40000000ULL; // bump allocator start for malloc stubs
    uint32_t rng_state = 1;             // state for rand()/srand()
    bool builtin_imports = true;        // enable small libc stubs
    std::function<bool(Context&, const char*)> import_hook; // optional custom resolver

    Context() {
        std::memset(x, 0, sizeof(x));
        std::memset(v, 0, sizeof(v));
        std::memset(vhi, 0, sizeof(vhi));
        std::memset(page_cache_base, 0xFF, sizeof(page_cache_base));
        std::memset(page_cache_ptr, 0, sizeof(page_cache_ptr));
        pages.reserve(PAGE_CACHE_SLOTS);
        pages.max_load_factor(0.7f);
    }
    void call_import(uint64_t at, const char* name);

    inline uint8_t* page(uint64_t addr) {
        uint64_t base = addr & ~0xFFFULL;
        unsigned slot = (unsigned)((base >> 12) & (PAGE_CACHE_SLOTS - 1));
        if (__builtin_expect(page_cache_base[slot] == base && page_cache_ptr[slot] != nullptr, 1)) return page_cache_ptr[slot];
        auto it = pages.find(base);
        uint8_t* raw;
        if (it == pages.end()) {
            auto p = std::make_unique<Page>();
            raw = p->b;
            pages.emplace(base, std::move(p));
        } else {
            raw = it->second->b;
        }
        page_cache_base[slot] = base;
        page_cache_ptr[slot] = raw;
        return raw;
    }
    inline uint8_t read8(uint64_t a) { return page(a)[a & 0xFFF]; }
    inline void write8(uint64_t a, uint8_t v) { page(a)[a & 0xFFF] = v; }
    inline uint64_t read(uint64_t a, unsigned bytes) {
        unsigned off = (unsigned)(a & 0xFFF);
        if (__builtin_expect(off + bytes <= 4096, 1)) {
            const uint8_t* p = page(a) + off;
            if (kLittleEndian && bytes <= 8) {
                uint64_t v = 0;
                std::memcpy(&v, p, bytes);
                return v;
            }
            uint64_t v = 0;
            for (unsigned i = 0; i < bytes; ++i) v |= (uint64_t)p[i] << (8 * i);
            return v;
        }
        uint64_t v = 0;
        unsigned done = 0;
        while (done < bytes) {
            uint64_t cur = a + done;
            unsigned off = (unsigned)(cur & 0xFFF);
            unsigned chunk = bytes - done;
            if (chunk > 4096u - off) chunk = 4096u - off;
            const uint8_t* p = page(cur) + off;
            if (kLittleEndian && chunk <= 8) {
                uint64_t part = 0;
                std::memcpy(&part, p, chunk);
                v |= part << (8 * done);
            } else {
                for (unsigned i = 0; i < chunk; ++i) v |= (uint64_t)p[i] << (8 * (done + i));
            }
            done += chunk;
        }
        return v;
    }
    inline void write(uint64_t a, uint64_t v, unsigned bytes) {
        unsigned off = (unsigned)(a & 0xFFF);
        if (__builtin_expect(off + bytes <= 4096, 1)) {
            uint8_t* p = page(a) + off;
            if (kLittleEndian && bytes <= 8) {
                std::memcpy(p, &v, bytes);
                return;
            }
            for (unsigned i = 0; i < bytes; ++i) p[i] = (uint8_t)(v >> (8 * i));
            return;
        }
        unsigned done = 0;
        while (done < bytes) {
            uint64_t cur = a + done;
            unsigned off = (unsigned)(cur & 0xFFF);
            unsigned chunk = bytes - done;
            if (chunk > 4096u - off) chunk = 4096u - off;
            uint8_t* p = page(cur) + off;
            if (kLittleEndian && chunk <= 8) {
                uint64_t part = v >> (8 * done);
                std::memcpy(p, &part, chunk);
            } else {
                for (unsigned i = 0; i < chunk; ++i) p[i] = (uint8_t)(v >> (8 * (done + i)));
            }
            done += chunk;
        }
    }
    inline void map_range(uint64_t addr, const uint8_t* data, size_t len) {
        size_t i = 0;
        while (i < len) {
            uint64_t a = addr + i;
            unsigned off = (unsigned)(a & 0xFFF);
            size_t chunk = 4096 - off;
            if (chunk > len - i) chunk = len - i;
            std::memcpy(page(a) + off, data + i, chunk);
            i += chunk;
        }
    }
    void unimplemented(uint64_t at, uint32_t word, const char* name) {
        ++unsupported;
        if (logged < log_limit) {
            ++logged;
            std::fprintf(stderr, "[ARM64Recomp] unsupported instruction %s at 0x%llX (0x%08X)\n",
                         name ? name : "?", (unsigned long long)at, word);
        }
    }
    void unimplemented_call(uint64_t target) {
        ++unsupported;
        if (logged < log_limit) {
            ++logged;
            std::fprintf(stderr, "[ARM64Recomp] call to unknown address 0x%llX\n",
                         (unsigned long long)target);
        }
    }
};

// ---- SIMD vector helpers (64-bit D or 128-bit Q registers) --------------
inline void load_vec(Context* c, unsigned reg, uint64_t addr, unsigned bytes) {
    if (bytes == 16) {
        c->v[reg] = c->read(addr, 8);
        c->vhi[reg] = c->read(addr + 8, 8);
    } else {
        c->v[reg] = c->read(addr, bytes);
        c->vhi[reg] = 0;
    }
}
inline void store_vec(Context* c, unsigned reg, uint64_t addr, unsigned bytes) {
    if (bytes == 16) {
        c->write(addr, c->v[reg], 8);
        c->write(addr + 8, c->vhi[reg], 8);
    } else {
        c->write(addr, c->v[reg], bytes);
    }
}
inline uint64_t vec_repeat(uint64_t val, unsigned bits) {
    uint64_t mask = bits >= 64 ? ~0ULL : ((1ULL << bits) - 1);
    uint64_t x = val & mask;
    uint64_t out = 0;
    for (unsigned shift = 0; shift < 64; shift += bits) out |= x << shift;
    return out;
}
inline void vec_dup(Context* c, unsigned rd, uint64_t val, unsigned bits, bool q) {
    uint64_t lo = vec_repeat(val, bits);
    c->v[rd] = lo;
    c->vhi[rd] = q ? lo : 0;
}
inline void vec_binop(Context* c, unsigned rd, unsigned rn, unsigned rm,
                      unsigned bits, bool is_sub, bool q) {
    uint64_t mask = bits >= 64 ? ~0ULL : ((1ULL << bits) - 1);
    auto one = [&](uint64_t a, uint64_t b) {
        uint64_t out = 0;
        for (unsigned shift = 0; shift < 64; shift += bits) {
            uint64_t x = (a >> shift) & mask;
            uint64_t y = (b >> shift) & mask;
            uint64_t r = is_sub ? (x - y) : (x + y);
            out |= (r & mask) << shift;
        }
        return out;
    };
    uint64_t lo = one(c->v[rn], c->v[rm]);
    uint64_t hi = q ? one(c->vhi[rn], c->vhi[rm]) : 0;
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}
inline uint64_t vec_elem_mask(unsigned bits) {
    return bits >= 64 ? ~0ULL : ((1ULL << bits) - 1);
}
inline int64_t vec_sext(uint64_t x, unsigned bits) {
    if (bits >= 64) return (int64_t)x;
    uint64_t m = 1ULL << (bits - 1);
    return (int64_t)((x ^ m) - m);
}
inline uint64_t vec_sat_abs(uint64_t e, unsigned bits) {
    uint64_t mask = vec_elem_mask(bits);
    int64_t s = vec_sext(e & mask, bits);
    int64_t minv, maxv;
    if (bits < 64) { minv = -(1LL << (bits - 1)); maxv = (1LL << (bits - 1)) - 1; }
    else { minv = INT64_MIN; maxv = INT64_MAX; }
    if (s == minv) return (uint64_t)maxv;
    return ((s < 0) ? (uint64_t)(-s) : (uint64_t)s) & mask;
}
inline uint64_t vec_sat_neg(uint64_t e, unsigned bits) {
    uint64_t mask = vec_elem_mask(bits);
    int64_t s = vec_sext(e & mask, bits);
    int64_t minv, maxv;
    if (bits < 64) { minv = -(1LL << (bits - 1)); maxv = (1LL << (bits - 1)) - 1; }
    else { minv = INT64_MIN; maxv = INT64_MAX; }
    if (s == minv) return (uint64_t)maxv;
    return (0ULL - e) & mask;
}
inline uint64_t vec_lane(uint64_t lo, uint64_t hi, unsigned bits, unsigned index) {
    unsigned shift = index * bits;
    uint64_t mask = vec_elem_mask(bits);
    if (shift < 64) return (lo >> shift) & mask;
    return (hi >> (shift - 64)) & mask;
}
inline void vec_dup_lane(Context* c, unsigned rd, unsigned rn, unsigned bits, unsigned index, bool q) {
    uint64_t e = vec_lane(c->v[rn], c->vhi[rn], bits, index);
    vec_dup(c, rd, e, bits, q);
}
inline void vec_ins_gpr(Context* c, unsigned rd, uint64_t val, unsigned bits, unsigned index) {
    unsigned shift = index * bits;
    uint64_t mask = vec_elem_mask(bits);
    if (shift >= 64) {
        unsigned sh = shift - 64;
        c->vhi[rd] = (c->vhi[rd] & ~(mask << sh)) | ((val & mask) << sh);
    } else {
        c->v[rd] = (c->v[rd] & ~(mask << shift)) | ((val & mask) << shift);
    }
}
inline uint64_t vec_get_lane(Context* c, unsigned rn, unsigned bits, unsigned index) {
    return vec_lane(c->v[rn], c->vhi[rn], bits, index);
}
inline uint64_t vec_get_lane_signed(Context* c, unsigned rn, unsigned bits, unsigned index) {
    return (uint64_t)vec_sext(vec_lane(c->v[rn], c->vhi[rn], bits, index), bits);
}
inline void vec_logic(Context* c, unsigned rd, unsigned rn, unsigned rm, bool q, int op) {
    auto one = [&](uint64_t a, uint64_t b, uint64_t d) -> uint64_t {
        switch (op) {
            case 0: return a & b;
            case 1: return a & ~b;
            case 2: return a | b;
            case 3: return a | ~b;
            case 4: return a ^ b;
            case 5: return a ^ ((a ^ b) & d);       // bsl
            case 6: return d ^ ((a ^ d) & b);       // bit
            default: return d ^ ((a ^ d) & ~b);     // bif
        }
    };
    uint64_t dlo = c->v[rd], dhi = c->vhi[rd];
    uint64_t lo = one(c->v[rn], c->v[rm], dlo);
    uint64_t hi = q ? one(c->vhi[rn], c->vhi[rm], dhi) : 0;
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}
inline void vec_mulop(Context* c, unsigned rd, unsigned rn, unsigned rm,
                      unsigned bits, bool q, int op) {
    uint64_t mask = vec_elem_mask(bits);
    auto one = [&](uint64_t a, uint64_t b, uint64_t d) -> uint64_t {
        uint64_t out = 0;
        for (unsigned sh = 0; sh < 64; sh += bits) {
            uint64_t x = (a >> sh) & mask;
            uint64_t y = (b >> sh) & mask;
            uint64_t p = (x * y) & mask;
            uint64_t acc = (d >> sh) & mask;
            uint64_t r = (op == 0) ? p : ((op == 1) ? (acc + p) : (acc - p));
            out |= (r & mask) << sh;
        }
        return out;
    };
    uint64_t dlo = c->v[rd], dhi = c->vhi[rd];
    uint64_t lo = one(c->v[rn], c->v[rm], dlo);
    uint64_t hi = q ? one(c->vhi[rn], c->vhi[rm], dhi) : 0;
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}
inline void vec_cmp(Context* c, unsigned rd, unsigned rn, unsigned rm,
                    unsigned bits, bool q, int op) {
    uint64_t mask = vec_elem_mask(bits);
    auto one = [&](uint64_t a, uint64_t b) -> uint64_t {
        uint64_t out = 0;
        for (unsigned sh = 0; sh < 64; sh += bits) {
            uint64_t x = (a >> sh) & mask;
            uint64_t y = (b >> sh) & mask;
            bool res;
            switch (op) {
                case 0: res = (x == y); break;
                case 1: res = ((x & y) != 0); break;
                case 2: res = vec_sext(x, bits) > vec_sext(y, bits); break;
                case 3: res = vec_sext(x, bits) >= vec_sext(y, bits); break;
                case 4: res = x > y; break;
                default: res = x >= y; break;
            }
            if (res) out |= mask << sh;
        }
        return out;
    };
    uint64_t lo = one(c->v[rn], c->v[rm]);
    uint64_t hi = q ? one(c->vhi[rn], c->vhi[rm]) : 0;
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}
inline void vec_minmax(Context* c, unsigned rd, unsigned rn, unsigned rm,
                       unsigned bits, bool q, int op) {
    uint64_t mask = vec_elem_mask(bits);
    auto one = [&](uint64_t a, uint64_t b) -> uint64_t {
        uint64_t out = 0;
        for (unsigned sh = 0; sh < 64; sh += bits) {
            uint64_t x = (a >> sh) & mask;
            uint64_t y = (b >> sh) & mask;
            bool pickx;
            switch (op) {
                case 0: pickx = vec_sext(x, bits) >= vec_sext(y, bits); break;  // smax
                case 1: pickx = vec_sext(x, bits) <= vec_sext(y, bits); break;  // smin
                case 2: pickx = x >= y; break;                                   // umax
                default: pickx = x <= y; break;                                  // umin
            }
            out |= ((pickx ? x : y) & mask) << sh;
        }
        return out;
    };
    uint64_t lo = one(c->v[rn], c->v[rm]);
    uint64_t hi = q ? one(c->vhi[rn], c->vhi[rm]) : 0;
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}
inline uint64_t vec_reverse_containers(uint64_t v, unsigned esize, unsigned csize) {
    uint64_t out = 0;
    uint64_t emask = vec_elem_mask(esize);
    uint64_t cmask = vec_elem_mask(csize);
    unsigned per = csize / esize;
    for (unsigned c0 = 0; c0 < 64; c0 += csize) {
        uint64_t cont = (v >> c0) & cmask;
        uint64_t rev = 0;
        for (unsigned i = 0; i < per; ++i)
            rev = (rev << esize) | ((cont >> (i * esize)) & emask);
        out |= (rev & cmask) << c0;
    }
    return out;
}
inline uint64_t vec_byte_popcount(uint64_t v) {
    uint64_t out = 0;
    for (unsigned sh = 0; sh < 64; sh += 8) {
        unsigned c = 0;
        unsigned b = (unsigned)((v >> sh) & 0xFF);
        while (b) { c += b & 1u; b >>= 1; }
        out |= (uint64_t)c << sh;
    }
    return out;
}
inline void vec_misc(Context* c, unsigned rd, unsigned rn, unsigned bits, bool q, int op) {
    uint64_t mask = vec_elem_mask(bits);
    auto one = [&](uint64_t x) -> uint64_t {
        switch (op) {
            case 0: return ~x;
            case 1: return vec_byte_popcount(x);
            case 2: return vec_reverse_containers(x, bits, 64);
            case 3: return vec_reverse_containers(x, bits, 32);
            case 4: return vec_reverse_containers(x, 8, 16);
            default: break;
        }
        uint64_t out = 0;
        for (unsigned sh = 0; sh < 64; sh += bits) {
            uint64_t e = (x >> sh) & mask;
            uint64_t r = 0;
            switch (op) {
                case 5: { // cls: leading bits equal to sign, excluding the sign bit
                    unsigned sign = (unsigned)((e >> (bits - 1)) & 1);
                    uint64_t y = (sign ? ~e : e) & mask;
                    unsigned z = 0;
                    while (z < bits && ((y >> (bits - 1 - z)) & 1ULL) == 0) ++z;
                    r = z > 0 ? z - 1 : 0;
                    break;
                }
                case 6: { // clz
                    unsigned z = 0;
                    while (z < bits && ((e >> (bits - 1 - z)) & 1ULL) == 0) ++z;
                    r = z;
                    break;
                }
                case 7: { // abs
                    int64_t s = vec_sext(e, bits);
                    r = s < 0 ? ((0ULL - e) & mask) : e;
                    break;
                }
                case 8: r = (0ULL - e) & mask; break; // neg
                case 9: r = (e == 0) ? mask : 0; break; // cmeq #0
                case 10: r = vec_sext(e, bits) > 0 ? mask : 0; break;  // cmgt #0
                case 11: r = vec_sext(e, bits) >= 0 ? mask : 0; break; // cmge #0
                case 12: r = vec_sext(e, bits) <= 0 ? mask : 0; break; // cmle #0
                case 13: r = vec_sext(e, bits) < 0 ? mask : 0; break;  // cmlt #0
                case 14: r = vec_sat_abs(e, bits); break;              // sqabs
                default: r = vec_sat_neg(e, bits); break;              // sqneg
            }
            out |= (r & mask) << sh;
        }
        return out;
    };
    uint64_t lo = one(c->v[rn]);
    uint64_t hi = q ? one(c->vhi[rn]) : 0;
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}
inline void vec_movi(Context* c, unsigned rd, uint64_t elem, unsigned bits, bool q, int op) {
    uint64_t lo = vec_repeat(elem, bits);
    switch (op) {
        case 0: c->v[rd] = lo; c->vhi[rd] = q ? lo : 0; break;
        case 1: c->v[rd] = ~lo; c->vhi[rd] = q ? ~lo : 0; break;
        case 2: c->v[rd] |= lo; if (q) c->vhi[rd] |= lo; break;
        default: c->v[rd] &= ~lo; if (q) c->vhi[rd] &= ~lo; break;
    }
}
inline void vec_shift_imm(Context* c, unsigned rd, unsigned rn, unsigned bits,
                          bool q, bool is_left, bool arith, unsigned shift) {
    uint64_t mask = vec_elem_mask(bits);
    auto one = [&](uint64_t x) -> uint64_t {
        uint64_t out = 0;
        for (unsigned sh = 0; sh < 64; sh += bits) {
            uint64_t e = (x >> sh) & mask;
            uint64_t r;
            if (is_left) r = (shift >= 64) ? 0 : ((e << shift) & mask);
            else if (arith) r = (uint64_t)(vec_sext(e, bits) >> shift) & mask;
            else r = e >> shift;
            out |= (r & mask) << sh;
        }
        return out;
    };
    uint64_t lo = one(c->v[rn]);
    uint64_t hi = q ? one(c->vhi[rn]) : 0;
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}

// ---- LSE atomics ----------------------------------------------------------
inline uint64_t atomic_cas(Context* c, uint64_t addr, uint64_t comparev,
                           uint64_t newv, unsigned bytes) {
    uint64_t old = c->read(addr, bytes);
    uint64_t m = bytes >= 8 ? ~0ULL : ((1ULL << (bytes * 8)) - 1);
    if ((old & m) == (comparev & m)) c->write(addr, newv, bytes);
    return old & m;
}
inline uint64_t atomic_op(Context* c, uint64_t addr, uint64_t value,
                          unsigned bytes, int op) {
    uint64_t old = c->read(addr, bytes);
    uint64_t m = bytes >= 8 ? ~0ULL : ((1ULL << (bytes * 8)) - 1);
    uint64_t a = old & m, b = value & m, r = a;
    auto sx = [&](uint64_t x) -> int64_t {
        uint64_t s = 1ULL << (bytes * 8 - 1);
        return (int64_t)((x ^ s) - s);
    };
    switch (op) {
        case 0: r = a + b; break;                              // add
        case 1: r = a & ~b; break;                             // clr
        case 2: r = a ^ b; break;                              // eor
        case 3: r = a | b; break;                              // set
        case 4: r = sx(a) >= sx(b) ? a : b; break;             // smax
        case 5: r = sx(a) <= sx(b) ? a : b; break;             // smin
        case 6: r = a >= b ? a : b; break;                     // umax
        case 7: r = a <= b ? a : b; break;                     // umin
        default: r = b; break;                                 // swap
    }
    c->write(addr, r & m, bytes);
    return a;
}

// Small built-in libc stubs for common imported functions. Return false when the
// import is unknown, so the caller can log it or use import_hook.
inline bool default_import(Context& c, const char* name) {
    if (!name || !*name) return false;
    switch (name[0]) {
        case 'a': case 'b': case 'c': case 'd': case 'e': case 'f':
        case 'g': case 'i': case 'm': case 'p': case 'r': case 's':
        case 't': case '_':
            break;
        default:
            return false;
    }
    auto eq = [&](const char* s) { return std::strcmp(name, s) == 0; };
    auto read_str = [&](uint64_t addr, size_t maxlen) {
        std::string s;
        s.reserve(maxlen < 256 ? maxlen : 256);
        size_t i = 0;
        while (i < maxlen) {
            uint64_t w = c.read(addr + i, 8);
            for (unsigned k = 0; k < 8 && i + k < maxlen; ++k) {
                uint8_t ch = (uint8_t)(w >> (8 * k));
                if (!ch) return s;
                s.push_back((char)ch);
            }
            i += 8;
        }
        return s;
    };
    auto copy_bytes = [&](uint64_t dst, uint64_t src, uint64_t n) {
        uint64_t i = 0;
        while (i < n) {
            uint64_t d = dst + i, s = src + i;
            unsigned doff = (unsigned)(d & 0xFFF), soff = (unsigned)(s & 0xFFF);
            uint64_t chunk = n - i;
            if (chunk > 4096u - doff) chunk = 4096u - doff;
            if (chunk > 4096u - soff) chunk = 4096u - soff;
            std::memmove(c.page(d) + doff, c.page(s) + soff, (size_t)chunk);
            i += chunk;
        }
    };
    auto copy_bytes_back = [&](uint64_t dst, uint64_t src, uint64_t n) {
        uint64_t i = n;
        while (i > 0) {
            uint64_t d = dst + i - 1, s = src + i - 1;
            uint64_t chunk = i;
            uint64_t db = (d & 0xFFF) + 1, sb = (s & 0xFFF) + 1;
            if (chunk > db) chunk = db;
            if (chunk > sb) chunk = sb;
            uint64_t start = i - chunk;
            std::memmove(c.page(dst + start) + ((dst + start) & 0xFFF),
                         c.page(src + start) + ((src + start) & 0xFFF),
                         (size_t)chunk);
            i = start;
        }
    };
    if ((name[0] == 's' && eq("strlen"))) {
        uint64_t a = c.x[0], n = 0;
        while (n < (1ULL << 24)) {
            uint64_t w = c.read(a + n, 8);
            for (unsigned k = 0; k < 8; ++k) {
                if (((w >> (8 * k)) & 0xFF) == 0) {
                    c.x[0] = n + k;
                    return true;
                }
            }
            n += 8;
        }
        c.x[0] = n;
        return true;
    }
    if ((name[0] == 's' && eq("strcmp"))) {
        uint64_t a = c.x[0], b = c.x[1];
        int res = 0;
        uint64_t i = 0;
        while (i < (1ULL << 24)) {
            uint64_t x = c.read(a + i, 8), y = c.read(b + i, 8);
            if (x != y) {
                for (unsigned k = 0; k < 8; ++k) {
                    uint8_t xb = (uint8_t)(x >> (8 * k));
                    uint8_t yb = (uint8_t)(y >> (8 * k));
                    if (xb != yb) { res = (int)xb - (int)yb; break; }
                    if (!xb) break;
                }
                break;
            }
            uint64_t zero = x - 0x0101010101010101ULL;
            zero &= ~x;
            zero &= 0x8080808080808080ULL;
            if (zero) break;
            i += 8;
        }
        c.x[0] = (uint64_t)(int64_t)res;
        return true;
    }
    if ((name[0] == 's' && eq("strcpy")) || (name[0] == 's' && eq("strncpy"))) {
        uint64_t dst = c.x[0], src = c.x[1];
        bool is_strncpy = (name[0] == 's' && eq("strncpy"));
        uint64_t limit = is_strncpy ? c.x[2] : (1ULL << 24);
        auto str_len8 = [&](uint64_t a, uint64_t lim) -> uint64_t {
            uint64_t n = 0;
            while (n + 8 <= lim) {
                uint64_t w = c.read(a + n, 8);
                uint64_t zero = w - 0x0101010101010101ULL;
                zero &= ~w;
                zero &= 0x8080808080808080ULL;
                if (zero) {
                    for (unsigned k = 0; k < 8 && n + k < lim; ++k) {
                        if (((w >> (8 * k)) & 0xFF) == 0) return n + k;
                    }
                    return n + 8;
                }
                n += 8;
            }
            while (n < lim && c.read8(a + n)) ++n;
            return n;
        };
        uint64_t len = str_len8(src, limit);
        if (len < limit) ++len; // include terminating NUL for strcpy/strncpy
        copy_bytes(dst, src, len);
        if (is_strncpy) {
            uint64_t j = len;
            while (j < limit) {
                uint64_t cur = dst + j;
                unsigned off = (unsigned)(cur & 0xFFF);
                uint64_t chunk = limit - j;
                if (chunk > 4096u - off) chunk = 4096u - off;
                std::memset(c.page(dst + j) + off, 0, (size_t)chunk);
                j += chunk;
            }
        }
        c.x[0] = dst;
        return true;
    }
    if ((name[0] == 'm' && eq("memcpy")) || (name[0] == 'm' && eq("memmove"))) {
        uint64_t dst = c.x[0], src = c.x[1], n = c.x[2];
        bool overlap = dst > src && dst < src + n;
        if (overlap) copy_bytes_back(dst, src, n);
        else copy_bytes(dst, src, n);
        c.x[0] = dst;
        return true;
    }
    if ((name[0] == 'm' && eq("memset"))) {
        uint64_t dst = c.x[0];
        int v = (int)c.x[1];
        uint64_t n = c.x[2];
        uint64_t i = 0;
        while (i < n) {
            uint64_t cur = dst + i;
            unsigned off = (unsigned)(cur & 0xFFF);
            uint64_t chunk = n - i;
            if (chunk > 4096u - off) chunk = 4096u - off;
            std::memset(c.page(dst + i) + off, v, (size_t)chunk);
            i += chunk;
        }
        c.x[0] = dst;
        return true;
    }
    if ((name[0] == 'm' && eq("memcmp"))) {
        uint64_t a = c.x[0], b = c.x[1], n = c.x[2];
        int res = 0;
        uint64_t i = 0;
        while (i + 8 <= n) {
            uint64_t x = c.read(a + i, 8), y = c.read(b + i, 8);
            if (x != y) {
                for (unsigned k = 0; k < 8; ++k) {
                    uint8_t xb = (uint8_t)(x >> (8 * k)), yb = (uint8_t)(y >> (8 * k));
                    if (xb != yb) { res = (int)xb - (int)yb; break; }
                }
                c.x[0] = (uint64_t)(int64_t)res;
                return true;
            }
            i += 8;
        }
        for (; i < n; ++i) {
            uint8_t x = c.read8(a + i), y = c.read8(b + i);
            if (x != y) { res = (int)x - (int)y; break; }
        }
        c.x[0] = (uint64_t)(int64_t)res;
        return true;
    }
    if ((name[0] == 'p' && eq("puts"))) {
        std::string s = read_str(c.x[0], 1 << 20);
        std::fputs(s.c_str(), stdout);
        std::fputc('\n', stdout);
        std::fflush(stdout);
        c.x[0] = 1; // non-negative on success
        return true;
    }
    if ((name[0] == 'p' && eq("putchar"))) {
        std::fputc((int)(unsigned char)c.x[0], stdout);
        std::fflush(stdout);
        c.x[0] = (uint64_t)(unsigned char)c.x[0];
        return true;
    }
    if ((name[0] == 'm' && eq("malloc"))) {
        uint64_t size = c.x[0];
        uint64_t p = c.heap_next;
        c.heap_next = (p + size + 15) & ~15ULL;
        c.x[0] = p;
        return true;
    }
    if ((name[0] == 'c' && eq("calloc"))) {
        uint64_t total = c.x[0] * c.x[1];
        uint64_t p = c.heap_next;
        c.heap_next = (p + total + 15) & ~15ULL;
        c.x[0] = p; // page memory starts zeroed
        return true;
    }
    if ((name[0] == 'f' && eq("free"))) { return true; }
    if ((name[0] == 'a' && eq("abort"))) { c.halted = true; c.exit_code = 134; return true; }
    if ((name[0] == 'e' && eq("exit")) || (name[0] == '_' && eq("_exit"))) {
        c.halted = true;
        c.exit_code = (int)(int32_t)c.x[0];
        return true;
    }
    auto alloc = [&](uint64_t size) -> uint64_t {
        uint64_t p = c.heap_next;
        c.heap_next = (p + size + 15) & ~15ULL;
        return p;
    };
    auto cstr_ptr = [&](const std::string& s) -> uint64_t {
        uint64_t p = alloc(s.size() + 1);
        uint64_t i = 0;
        while (i < s.size()) {
            uint64_t cur = p + i;
            unsigned off = (unsigned)(cur & 0xFFF);
            uint64_t chunk = s.size() - i;
            if (chunk > 4096u - off) chunk = 4096u - off;
            std::memcpy(c.page(p + i) + off, s.data() + i, (size_t)chunk);
            i += chunk;
        }
        c.write8(p + s.size(), 0);
        return p;
    };
    if ((name[0] == 's' && eq("strnlen"))) {
        uint64_t a = c.x[0], lim = c.x[1], n = 0;
        auto str_len8 = [&](uint64_t addr, uint64_t limit) -> uint64_t {
            uint64_t i = 0;
            while (i + 8 <= limit) {
                uint64_t w = c.read(addr + i, 8);
                uint64_t zero = w - 0x0101010101010101ULL;
                zero &= ~w;
                zero &= 0x8080808080808080ULL;
                if (zero) {
                    for (unsigned k = 0; k < 8 && i + k < limit; ++k) {
                        if (((w >> (8 * k)) & 0xFF) == 0) return i + k;
                    }
                    return i + 8;
                }
                i += 8;
            }
            while (i < limit && c.read8(addr + i)) ++i;
            return i;
        };
        n = str_len8(a, lim);
        c.x[0] = n;
        return true;
    }
    if ((name[0] == 's' && eq("strncmp"))) {
        uint64_t a = c.x[0], b = c.x[1], lim = c.x[2];
        int res = 0;
        uint64_t i = 0;
        while (i + 8 <= lim) {
            uint64_t x = c.read(a + i, 8), y = c.read(b + i, 8);
            if (x != y) {
                for (unsigned k = 0; k < 8; ++k) {
                    uint8_t xb = (uint8_t)(x >> (8 * k)), yb = (uint8_t)(y >> (8 * k));
                    if (xb != yb) { res = (int)xb - (int)yb; break; }
                    if (!xb) break;
                }
                break;
            }
            uint64_t zero = x - 0x0101010101010101ULL;
            zero &= ~x;
            zero &= 0x8080808080808080ULL;
            if (zero) break;
            i += 8;
        }
        for (; i < lim && !res; ++i) {
            uint8_t x = c.read8(a + i), y = c.read8(b + i);
            if (x != y) { res = (int)x - (int)y; break; }
            if (!x) break;
        }
        c.x[0] = (uint64_t)(int64_t)res;
        return true;
    }
    if ((name[0] == 's' && eq("strcat"))) {
        uint64_t dst = c.x[0], src = c.x[1];
        auto str_len8 = [&](uint64_t addr, uint64_t limit) -> uint64_t {
            uint64_t i = 0;
            while (i + 8 <= limit) {
                uint64_t w = c.read(addr + i, 8);
                uint64_t zero = w - 0x0101010101010101ULL;
                zero &= ~w;
                zero &= 0x8080808080808080ULL;
                if (zero) {
                    for (unsigned k = 0; k < 8 && i + k < limit; ++k) {
                        if (((w >> (8 * k)) & 0xFF) == 0) return i + k;
                    }
                    return i + 8;
                }
                i += 8;
            }
            while (i < limit && c.read8(addr + i)) ++i;
            return i;
        };
        uint64_t dlen = str_len8(dst, 1ULL << 24);
        uint64_t slen = str_len8(src, 1ULL << 24);
        ++slen; // include terminating NUL
        copy_bytes(dst + dlen, src, slen);
        c.x[0] = dst;
        return true;
    }
    if ((name[0] == 's' && eq("strchr")) || (name[0] == 's' && eq("strrchr"))) {
        uint64_t a = c.x[0];
        uint8_t target = (uint8_t)c.x[1];
        uint64_t res = 0;
        uint64_t i = 0;
        bool is_strr = (name[0] == 's' && eq("strrchr"));
        while (i < (1ULL << 24)) {
            uint64_t w = c.read(a + i, 8);
            bool stop = false;
            for (unsigned k = 0; k < 8; ++k) {
                uint8_t ch = (uint8_t)(w >> (8 * k));
                if (ch == target) {
                    if (!is_strr) { res = a + i + k; stop = true; break; }
                    res = a + i + k;
                }
                if (!ch) { stop = true; break; }
            }
            if (stop) break;
            i += 8;
        }
        c.x[0] = res;
        return true;
    }
    if ((name[0] == 's' && eq("strstr"))) {
        uint64_t a = c.x[0], b = c.x[1];
        std::string hay = read_str(a, 1 << 22), needle = read_str(b, 1 << 22);
        size_t pos = needle.empty() ? 0 : hay.find(needle);
        c.x[0] = (pos == std::string::npos) ? 0 : a + pos;
        return true;
    }
    if ((name[0] == 's' && eq("strcasecmp"))) {
        uint64_t a = c.x[0], b = c.x[1];
        int res = 0;
        uint64_t i = 0;
        while (i + 8 <= (1ULL << 24)) {
            uint64_t xw = c.read(a + i, 8), yw = c.read(b + i, 8);
            bool stop = false;
            for (unsigned k = 0; k < 8; ++k) {
                int x = std::tolower((unsigned char)(xw >> (8 * k)));
                int y = std::tolower((unsigned char)(yw >> (8 * k)));
                if (x != y) { res = x - y; stop = true; break; }
                if (!x) { stop = true; break; }
            }
            if (stop) break;
            i += 8;
        }
        for (; i < (1ULL << 24) && !res; ++i) {
            int x = std::tolower((unsigned char)c.read8(a + i));
            int y = std::tolower((unsigned char)c.read8(b + i));
            if (x != y) { res = x - y; break; }
            if (!x) break;
        }
        c.x[0] = (uint64_t)(int64_t)res;
        return true;
    }
    if ((name[0] == 'a' && eq("atoi")) || (name[0] == 'a' && eq("atol")) || (name[0] == 's' && eq("strtol"))) {
        std::string s = read_str(c.x[0], 256);
        bool is_strtol = (name[0] == 's' && eq("strtol"));
        unsigned base = 10;
        size_t i = 0;
        while (i < s.size() && std::isspace((unsigned char)s[i])) ++i;
        bool neg = false;
        if (i < s.size() && (s[i] == '-' || s[i] == '+')) { neg = s[i] == '-'; ++i; }
        if (is_strtol) {
            base = (unsigned)c.x[2];
            if (base == 0) {
                if (i + 1 < s.size() && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) base = 16;
                else if (i < s.size() && s[i] == '0') base = 8;
                else base = 10;
            }
            if (base < 2 || base > 36) base = 10;
            if (base == 16 && i + 1 < s.size() && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) i += 2;
        }
        size_t digits_start = i;
        unsigned long long v = 0;
        for (; i < s.size(); ++i) {
            char ch = s[i];
            int d = -1;
            if (ch >= '0' && ch <= '9') d = ch - '0';
            else if (ch >= 'a' && ch <= 'z') d = ch - 'a' + 10;
            else if (ch >= 'A' && ch <= 'Z') d = ch - 'A' + 10;
            if (d < 0 || (unsigned)d >= base) break;
            v = v * base + (unsigned)d;
        }
        long long sv = neg ? -(long long)v : (long long)v;
        if (is_strtol) {
            uint64_t end = i > digits_start ? c.x[0] + (uint64_t)i : c.x[0];
            if (c.x[1]) c.write(c.x[1], end, 8);
            c.x[0] = (uint64_t)sv;
        } else {
            c.x[0] = (name[0] == 'a' && eq("atoi")) ? (uint64_t)(int64_t)(int32_t)sv : (uint64_t)sv;
        }
        return true;
    }
    if ((name[0] == 's' && eq("strdup")) || (name[0] == 's' && eq("strndup"))) {
        uint64_t src = c.x[0];
        uint64_t lim = (name[0] == 's' && eq("strdup")) ? (1ULL << 24) : c.x[1];
        auto str_len8 = [&](uint64_t addr, uint64_t limit) -> uint64_t {
            uint64_t i = 0;
            while (i + 8 <= limit) {
                uint64_t w = c.read(addr + i, 8);
                uint64_t zero = w - 0x0101010101010101ULL;
                zero &= ~w;
                zero &= 0x8080808080808080ULL;
                if (zero) {
                    for (unsigned k = 0; k < 8 && i + k < limit; ++k) {
                        if (((w >> (8 * k)) & 0xFF) == 0) return i + k;
                    }
                    return i + 8;
                }
                i += 8;
            }
            while (i < limit && c.read8(addr + i)) ++i;
            return i;
        };
        uint64_t len = str_len8(src, lim);
        std::string s;
        s.reserve(len);
        uint64_t i = 0;
        while (i + 8 <= len) {
            uint64_t w = c.read(src + i, 8);
            for (unsigned k = 0; k < 8; ++k) s.push_back((char)(w >> (8 * k)));
            i += 8;
        }
        while (i < len) s.push_back((char)c.read8(src + i++));
        c.x[0] = cstr_ptr(s);
        return true;
    }
    if ((name[0] == 'r' && eq("realloc"))) {
        uint64_t p = c.x[0], size = c.x[1];
        if (!p || !size) { c.x[0] = p && !size ? p : alloc(size); return true; }
        uint64_t np = alloc(size);
        // Copy in page-sized chunks; the old allocation size is unknown.
        copy_bytes(np, p, size);
        c.x[0] = np;
        return true;
    }
    if ((name[0] == 'm' && eq("memchr"))) {
        uint64_t a = c.x[0], n = c.x[2];
        uint8_t target = (uint8_t)c.x[1];
        uint64_t res = 0;
        uint64_t i = 0;
        while (i + 8 <= n) {
            uint64_t w = c.read(a + i, 8);
            for (unsigned k = 0; k < 8; ++k) {
                if ((uint8_t)(w >> (8 * k)) == target) { res = a + i + k; i = n; break; }
            }
            i += 8;
        }
        for (; i < n && !res; ++i) {
            if (c.read8(a + i) == target) { res = a + i; break; }
        }
        c.x[0] = res;
        return true;
    }
    if ((name[0] == 'b' && eq("bzero"))) {
        uint64_t dst = c.x[0], n = c.x[1];
        uint64_t i = 0;
        while (i < n) {
            uint64_t cur = dst + i;
            unsigned off = (unsigned)(cur & 0xFFF);
            uint64_t chunk = n - i;
            if (chunk > 4096u - off) chunk = 4096u - off;
            std::memset(c.page(dst + i) + off, 0, (size_t)chunk);
            i += chunk;
        }
        c.x[0] = 0;
        return true;
    }
    if ((name[0] == 'b' && eq("bcmp"))) {
        uint64_t a = c.x[0], b = c.x[1], n = c.x[2];
        int res = 0;
        uint64_t i = 0;
        while (i + 8 <= n) {
            uint64_t x = c.read(a + i, 8), y = c.read(b + i, 8);
            if (x != y) {
                for (unsigned k = 0; k < 8; ++k) {
                    uint8_t xb = (uint8_t)(x >> (8 * k)), yb = (uint8_t)(y >> (8 * k));
                    if (xb != yb) { res = (int)xb - (int)yb; break; }
                }
                c.x[0] = (uint64_t)(int64_t)res;
                return true;
            }
            i += 8;
        }
        for (; i < n; ++i) {
            uint8_t x = c.read8(a + i), y = c.read8(b + i);
            if (x != y) { res = (int)x - (int)y; break; }
        }
        c.x[0] = (uint64_t)(int64_t)res;
        return true;
    }
    if ((name[0] == '_' && eq("__android_log_print"))) {
        std::string tag = read_str(c.x[1], 256);
        std::string msg = read_str(c.x[2], 2048);
        std::fprintf(stderr, "[%s] %s\n", tag.c_str(), msg.c_str());
        c.x[0] = 0;
        return true;
    }
    if ((name[0] == '_' && eq("__cxa_guard_acquire"))) { c.x[0] = c.read8(c.x[0]) ? 0 : 1; return true; }
    if ((name[0] == '_' && eq("__cxa_guard_release")) || (name[0] == '_' && eq("__cxa_guard_abort"))) {
        c.write8(c.x[0], 1);
        c.x[0] = 0;
        return true;
    }
    if ((name[0] == '_' && eq("__cxa_atexit"))) { c.x[0] = 0; return true; }
    if ((name[0] == '_' && eq("__stack_chk_fail")) || (name[0] == '_' && eq("__cxa_pure_virtual"))) {
        c.halted = true;
        c.exit_code = 134;
        return true;
    }
    if ((name[0] == '_' && eq("_Znwm")) || (name[0] == '_' && eq("_Znam")) || (name[0] == '_' && eq("_Znwj"))) {
        c.x[0] = alloc(c.x[0]);
        return true;
    }
    if ((name[0] == '_' && eq("_ZdlPv")) || (name[0] == '_' && eq("_ZdaPv")) || (name[0] == '_' && eq("_ZdlPvm")) || (name[0] == '_' && eq("_ZdaPvm"))) { return true; }
    if ((name[0] == 'p' && eq("pthread_mutex_lock")) || (name[0] == 'p' && eq("pthread_mutex_unlock")) || (name[0] == 'p' && eq("pthread_mutex_trylock")) ||
        (name[0] == 'p' && eq("pthread_mutex_init")) || (name[0] == 'p' && eq("pthread_mutex_destroy")) || (name[0] == 'p' && eq("pthread_mutexattr_init")) ||
        (name[0] == 'p' && eq("pthread_mutexattr_destroy")) || (name[0] == 'p' && eq("pthread_mutexattr_settype")) ||
        (name[0] == 'p' && eq("pthread_cond_init")) || (name[0] == 'p' && eq("pthread_cond_destroy")) || (name[0] == 'p' && eq("pthread_cond_wait")) ||
        (name[0] == 'p' && eq("pthread_cond_signal")) || (name[0] == 'p' && eq("pthread_cond_broadcast")) || (name[0] == 'p' && eq("pthread_once")) ||
        (name[0] == 's' && eq("sched_yield")) || (name[0] == 'u' && eq("usleep")) || (name[0] == 's' && eq("sleep")) || (name[0] == 'n' && eq("nanosleep")) || (name[0] == 'c' && eq("close"))) {
        c.x[0] = 0;
        return true;
    }
    if ((name[0] == 'c' && eq("clock_gettime")) || (name[0] == 'g' && eq("gettimeofday"))) {
        if (c.x[1]) c.write(c.x[1], 0, 16);
        c.x[0] = 0;
        return true;
    }
    if ((name[0] == 't' && eq("time"))) {
        uint64_t t = 1767225600ULL; // 2026-01-01 UTC
        if (c.x[0]) c.write(c.x[0], t, 8);
        c.x[0] = t;
        return true;
    }
    if ((name[0] == 'g' && eq("getenv"))) { c.x[0] = 0; return true; }
    if ((name[0] == 'g' && eq("getpagesize")) || (name[0] == 's' && eq("sysconf"))) { c.x[0] = 4096; return true; }
    if ((name[0] == 'd' && eq("dlopen")) || (name[0] == 'd' && eq("dlsym")) || (name[0] == 'd' && eq("dlclose")) || (name[0] == 'd' && eq("dlerror"))) { c.x[0] = 0; return true; }
    if ((name[0] == '_' && eq("__errno"))) { c.x[0] = 0x3FF00000ULL; return true; }
    if ((name[0] == 's' && eq("srand"))) { c.rng_state = (uint32_t)c.x[0] ? (uint32_t)c.x[0] : 1; return true; }
    if ((name[0] == 'r' && eq("rand"))) {
        c.rng_state = c.rng_state * 1103515245u + 12345u;
        c.x[0] = (c.rng_state >> 16) & 0x7FFF;
        return true;
    }
    if ((name[0] == 'i' && eq("isspace")) || (name[0] == 'i' && eq("isdigit")) || (name[0] == 'i' && eq("isalpha")) || (name[0] == 'i' && eq("isalnum")) ||
        (name[0] == 't' && eq("toupper")) || (name[0] == 't' && eq("tolower"))) {
        unsigned char ch = (unsigned char)c.x[0];
        if ((name[0] == 'i' && eq("isspace"))) c.x[0] = std::isspace(ch) ? 1 : 0;
        else if ((name[0] == 'i' && eq("isdigit"))) c.x[0] = std::isdigit(ch) ? 1 : 0;
        else if ((name[0] == 'i' && eq("isalpha"))) c.x[0] = std::isalpha(ch) ? 1 : 0;
        else if ((name[0] == 'i' && eq("isalnum"))) c.x[0] = std::isalnum(ch) ? 1 : 0;
        else if ((name[0] == 't' && eq("toupper"))) c.x[0] = (uint64_t)std::toupper(ch);
        else c.x[0] = (uint64_t)std::tolower(ch);
        return true;
    }
    auto format_args = [&](const std::string& fmt, int first) {
        std::string out;
        out.reserve(fmt.size() * 2);
        int argi = first;
        for (size_t i = 0; i < fmt.size(); ++i) {
            if (fmt[i] != '%' || i + 1 >= fmt.size()) { out.push_back(fmt[i]); continue; }
            size_t j = i + 1;
            while (j < fmt.size() && (fmt[j] == '-' || fmt[j] == '+' || fmt[j] == ' ' ||
                                      fmt[j] == '#' || fmt[j] == '0' ||
                                      (fmt[j] >= '0' && fmt[j] <= '9'))) ++j;
            bool is_long = false;
            while (j < fmt.size() && (fmt[j] == 'l' || fmt[j] == 'h' || fmt[j] == 'z')) {
                if (fmt[j] == 'l') is_long = true;
                ++j;
            }
            if (j >= fmt.size()) { out.push_back('%'); break; }
            char spec = fmt[j];
            if (spec == '%') { out.push_back('%'); i = j; continue; }
            uint64_t v = argi <= 7 ? c.x[argi++] : 0;
            char buf[64];
            if (spec == 'd' || spec == 'i') {
                if (is_long) std::snprintf(buf, sizeof(buf), "%lld", (long long)v);
                else std::snprintf(buf, sizeof(buf), "%d", (int)(int32_t)(uint32_t)v);
                out += buf;
            } else if (spec == 'u') {
                if (is_long) std::snprintf(buf, sizeof(buf), "%llu", (unsigned long long)v);
                else std::snprintf(buf, sizeof(buf), "%u", (unsigned)(uint32_t)v);
                out += buf;
            } else if (spec == 'x' || spec == 'X' || spec == 'p') {
                if (spec == 'p') std::snprintf(buf, sizeof(buf), "0x%llx", (unsigned long long)v);
                else if (is_long) std::snprintf(buf, sizeof(buf), spec == 'x' ? "%llx" : "%llX", (unsigned long long)v);
                else std::snprintf(buf, sizeof(buf), spec == 'x' ? "%x" : "%X", (unsigned)(uint32_t)v);
                out += buf;
            } else if (spec == 'c') {
                out.push_back((char)(int)v);
            } else if (spec == 's') {
                if (v) out += read_str(v, 1 << 20);
                else out += "(null)";
            } else {
                out.push_back('%'); out.push_back(spec); --argi;
            }
            i = j;
        }
        return out;
    };
    if ((name[0] == 'p' && eq("printf"))) {
        std::string out = format_args(read_str(c.x[0], 4096), 1);
        std::fputs(out.c_str(), stdout);
        std::fflush(stdout);
        c.x[0] = (uint64_t)out.size();
        return true;
    }
    if ((name[0] == 's' && eq("snprintf")) || (name[0] == 's' && eq("sprintf"))) {
        bool bounded = (name[0] == 's' && eq("snprintf"));
        uint64_t dst = c.x[0];
        uint64_t lim = bounded ? c.x[1] : (1ULL << 24);
        std::string out = format_args(read_str(c.x[bounded ? 2 : 1], 4096), bounded ? 3 : 2);
        uint64_t n = (uint64_t)out.size();
        if (n + 1 > lim && lim > 0) n = lim - 1;
        uint64_t i = 0;
        while (i < n) {
            uint64_t cur = dst + i;
            unsigned off = (unsigned)(cur & 0xFFF);
            uint64_t chunk = n - i;
            if (chunk > 4096u - off) chunk = 4096u - off;
            std::memcpy(c.page(dst + i) + off, out.data() + i, (size_t)chunk);
            i += chunk;
        }
        if (lim > 0) c.write8(dst + n, 0);
        c.x[0] = (uint64_t)out.size();
        return true;
    }
    if ((name[0] == 'a' && eq("atoll")) || (name[0] == 's' && eq("strtoll")) || (name[0] == 's' && eq("strtoul"))) {
        std::string s = read_str(c.x[0], 256);
        bool is_strto = (name[0] == 's' && (eq("strtoll") || eq("strtoul")));
        unsigned base = 10;
        size_t i = 0;
        while (i < s.size() && std::isspace((unsigned char)s[i])) ++i;
        bool neg = false;
        if (i < s.size() && (s[i] == '-' || s[i] == '+')) { neg = s[i] == '-'; ++i; }
        if (is_strto) {
            base = (unsigned)c.x[2];
            if (base == 0) {
                if (i + 1 < s.size() && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) base = 16;
                else if (i < s.size() && s[i] == '0') base = 8;
                else base = 10;
            }
            if (base < 2 || base > 36) base = 10;
            if (base == 16 && i + 1 < s.size() && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) i += 2;
        }
        size_t digits_start = i;
        unsigned long long v = 0;
        for (; i < s.size(); ++i) {
            char ch = s[i];
            int d = -1;
            if (ch >= '0' && ch <= '9') d = ch - '0';
            else if (ch >= 'a' && ch <= 'z') d = ch - 'a' + 10;
            else if (ch >= 'A' && ch <= 'Z') d = ch - 'A' + 10;
            if (d < 0 || (unsigned)d >= base) break;
            v = v * base + (unsigned)d;
        }
        if (neg) v = (unsigned long long)(-(long long)v);
        if (is_strto) {
            uint64_t end = i > digits_start ? c.x[0] + (uint64_t)i : c.x[0];
            if (c.x[1]) c.write(c.x[1], end, 8);
        }
        c.x[0] = (uint64_t)v;
        return true;
    }
    return false;
}

inline void Context::call_import(uint64_t at, const char* name) {
    if (import_hook && import_hook(*this, name)) return;
    if (builtin_imports && default_import(*this, name)) return;
    ++unsupported;
    if (logged < log_limit) {
        ++logged;
        std::fprintf(stderr, "[ARM64Recomp] missing import %s called from 0x%llX\n",
                     name ? name : "?", (unsigned long long)at);
    }
}

// ---------------------------------------------------------------- registers
inline uint64_t rget(Context* c, int n, bool sp) {
    if (n == 31) return sp ? c->sp : 0ULL;
    return c->x[n];
}
inline void rset(Context* c, int n, uint64_t v, bool sp) {
    if (n == 31) { if (sp) c->sp = v; return; }
    c->x[n] = v;
}
inline void set_pc(Context* c, uint64_t v) { c->pc = v; }

// ------------------------------------------------------------ floating point
inline float fp_f32(uint64_t bits) {
    uint32_t u = (uint32_t)bits;
    float f;
    std::memcpy(&f, &u, 4);
    return f;
}
inline uint64_t fp_f32b(float f) {
    uint32_t u;
    std::memcpy(&u, &f, 4);
    return (uint64_t)u;
}
inline double fp_f64(uint64_t bits) {
    double d;
    std::memcpy(&d, &bits, 8);
    return d;
}
inline uint64_t fp_f64b(double d) {
    uint64_t u;
    std::memcpy(&u, &d, 8);
    return u;
}
inline uint64_t fp2_op(int op, uint64_t a, uint64_t b, int ftype) {
    if (ftype == 0) {
        float x = fp_f32(a), y = fp_f32(b), r = 0.0f;
        switch (op) { // 0 fmul, 1 fdiv, 2 fadd, 3 fsub, 4 fmax, 5 fmin, 6 fmaxnm, 7 fminnm, 8 fnmul
            case 0: r = x * y; break;
            case 1: r = x / y; break;
            case 2: r = x + y; break;
            case 3: r = x - y; break;
            case 4: r = (x > y) ? x : ((y > x) ? y : x); break;   // fmax
            case 5: r = (x < y) ? x : ((y < x) ? y : x); break;   // fmin
            case 6: r = std::fmax(x, y); break;                  // fmaxnm
            case 7: r = std::fmin(x, y); break;                  // fminnm
            default: r = -(x * y); break;                        // fnmul
        }
        return fp_f32b(r);
    }
    double x = fp_f64(a), y = fp_f64(b), r = 0.0;
    switch (op) {
        case 0: r = x * y; break;
        case 1: r = x / y; break;
        case 2: r = x + y; break;
        case 3: r = x - y; break;
        case 4: r = (x > y) ? x : ((y > x) ? y : x); break;
        case 5: r = (x < y) ? x : ((y < x) ? y : x); break;
        case 6: r = std::fmax(x, y); break;
        case 7: r = std::fmin(x, y); break;
        default: r = -(x * y); break;
    }
    return fp_f64b(r);
}
inline uint64_t fp3_op(int op, uint64_t a, uint64_t b, uint64_t c, int ftype) {
    // op: 0 fmadd, 1 fmsub, 2 fnmadd, 3 fnmsub
    if (ftype == 0) {
        float x = fp_f32(a), y = fp_f32(b), z = fp_f32(c), r;
        switch (op) {
            case 0: r = z + x * y; break;
            case 1: r = z - x * y; break;
            case 2: r = -(z + x * y); break;
            default: r = x * y - z; break;
        }
        return fp_f32b(r);
    }
    double x = fp_f64(a), y = fp_f64(b), z = fp_f64(c), r;
    switch (op) {
        case 0: r = z + x * y; break;
        case 1: r = z - x * y; break;
        case 2: r = -(z + x * y); break;
        default: r = x * y - z; break;
    }
    return fp_f64b(r);
}
inline uint64_t fp1_op(int op, uint64_t a, int ftype) {
    if (ftype == 0) {
        uint32_t bits = (uint32_t)a;
        float x = fp_f32(a);
        switch (op) {
            case 0: break;                                             // fmov
            case 1: bits &= 0x7FFFFFFFu; break;                        // fabs
            case 2: bits ^= 0x80000000u; break;                        // fneg
            case 3: bits = (uint32_t)fp_f32b(std::sqrt(x)); break;
            case 8: bits = (uint32_t)fp_f32b(std::nearbyint(x)); break; // frintn
            case 9: bits = (uint32_t)fp_f32b(std::ceil(x)); break;      // frintp
            case 10: bits = (uint32_t)fp_f32b(std::floor(x)); break;    // frintm
            case 11: bits = (uint32_t)fp_f32b(std::trunc(x)); break;    // frintz
            case 12: bits = (uint32_t)fp_f32b(std::round(x)); break;    // frinta
            case 13: case 14: bits = (uint32_t)fp_f32b(std::nearbyint(x)); break; // frintx/frinti
            default: break;
        }
        return (uint64_t)bits;
    }
    uint64_t bits = a;
    double x = fp_f64(a);
    switch (op) {
        case 0: break;
        case 1: bits &= 0x7FFFFFFFFFFFFFFFULL; break;
        case 2: bits ^= 0x8000000000000000ULL; break;
        case 3: bits = fp_f64b(std::sqrt(x)); break;
        case 8: bits = fp_f64b(std::nearbyint(x)); break;
        case 9: bits = fp_f64b(std::ceil(x)); break;
        case 10: bits = fp_f64b(std::floor(x)); break;
        case 11: bits = fp_f64b(std::trunc(x)); break;
        case 12: bits = fp_f64b(std::round(x)); break;
        case 13: case 14: bits = fp_f64b(std::nearbyint(x)); break;
        default: break;
    }
    return bits;
}
// Returns the NZCV bits for FCMP: unordered = C,V; equal = Z,C; less = N; greater = C.
inline uint32_t fp_cmp_flags(uint64_t a, uint64_t b, int ftype) {
    bool nan, eq, lt;
    if (ftype == 0) {
        float x = fp_f32(a), y = fp_f32(b);
        nan = std::isnan(x) || std::isnan(y);
        eq = (x == y);
        lt = (x < y);
    } else {
        double x = fp_f64(a), y = fp_f64(b);
        nan = std::isnan(x) || std::isnan(y);
        eq = (x == y);
        lt = (x < y);
    }
    if (nan) return FLAG_C | FLAG_V;
    if (eq) return FLAG_Z | FLAG_C;
    if (lt) return FLAG_N;
    return FLAG_C;
}
// Conversion between FP and integer. opcode: 0 signed round, 1 unsigned round,
// 2 scvtf, 3 ucvtf, 4 fcvtas, 5 fcvtau, 6/7 fmov. rmode: 0 nearest, 1 ceil,
// 2 floor, 3 zero.
inline uint64_t fp_int_op(int opcode, int rmode, uint64_t a, int sf, int ftype) {
    if (opcode == 6 || opcode == 7) return sf ? a : (a & 0xFFFFFFFFULL);
    if (opcode == 2 || opcode == 3) {
        double val;
        if (opcode == 2) val = sf ? (double)(int64_t)a : (double)(int32_t)(uint32_t)a;
        else val = sf ? (double)a : (double)(uint32_t)a;
        return (ftype == 0) ? fp_f32b((float)val) : fp_f64b(val);
    }
    bool is_signed = (opcode == 0 || opcode == 4);
    double v = (ftype == 0) ? (double)fp_f32(a) : fp_f64(a);
    double r;
    if (opcode == 4 || opcode == 5) r = std::round(v);
    else if (rmode == 1) r = std::ceil(v);
    else if (rmode == 2) r = std::floor(v);
    else if (rmode == 3) r = std::trunc(v);
    else r = std::nearbyint(v);
    if (is_signed) {
        if (sf) {
            if (std::isnan(r)) return 0x8000000000000000ULL;
            if (r >= 9223372036854775808.0) return 0x7FFFFFFFFFFFFFFFULL;
            if (r < -9223372036854775808.0) return 0x8000000000000000ULL;
            return (uint64_t)(int64_t)r;
        }
        if (std::isnan(r)) return (uint64_t)(uint32_t)0x80000000u;
        if (r >= 2147483648.0) return 0x7FFFFFFFULL;
        if (r <= -2147483648.0) return (uint64_t)(uint32_t)0x80000000u;
        return (uint64_t)(uint32_t)(int32_t)r;
    }
    if (std::isnan(r) || r <= 0.0) return 0ULL;
    if (sf) {
        if (r >= 18446744073709551616.0) return 0xFFFFFFFFFFFFFFFFULL;
        return (uint64_t)r;
    }
    if (r >= 4294967296.0) return 0xFFFFFFFFULL;
    return (uint64_t)(uint32_t)r;
}

// ---- SIMD vector floating-point and multiple-structure helpers -----------
inline void vec_fp_op(Context* c, unsigned rd, unsigned rn, unsigned rm,
                      unsigned bits, bool q, int op) {
    auto one = [&](uint64_t a, uint64_t b, uint64_t d) -> uint64_t {
        uint64_t out = 0;
        uint64_t mask = vec_elem_mask(bits);
        for (unsigned sh = 0; sh < 64; sh += bits) {
            uint64_t e1 = (a >> sh) & mask, e2 = (b >> sh) & mask, e3 = (d >> sh) & mask;
            uint64_t r;
            if (bits == 32) {
                float x = fp_f32(e1), y = fp_f32(e2), acc = fp_f32(e3), v = 0.0f;
                switch (op) {
                    case 0: v = x + y; break;
                    case 1: v = x - y; break;
                    case 2: v = x * y; break;
                    case 3: v = x / y; break;
                    case 4: v = acc + x * y; break;
                    default: v = acc - x * y; break;
                }
                r = fp_f32b(v);
            } else {
                double x = fp_f64(e1), y = fp_f64(e2), acc = fp_f64(e3), v = 0.0;
                switch (op) {
                    case 0: v = x + y; break;
                    case 1: v = x - y; break;
                    case 2: v = x * y; break;
                    case 3: v = x / y; break;
                    case 4: v = acc + x * y; break;
                    default: v = acc - x * y; break;
                }
                r = fp_f64b(v);
            }
            out |= (r & mask) << sh;
        }
        return out;
    };
    uint64_t dlo = c->v[rd], dhi = c->vhi[rd];
    uint64_t lo = one(c->v[rn], c->v[rm], dlo);
    uint64_t hi = q ? one(c->vhi[rn], c->vhi[rm], dhi) : 0;
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}
inline void vec_fp_cmp(Context* c, unsigned rd, unsigned rn, unsigned rm,
                       unsigned bits, bool q, int op) {
    uint64_t mask = vec_elem_mask(bits);
    auto one = [&](uint64_t a, uint64_t b) -> uint64_t {
        uint64_t out = 0;
        for (unsigned sh = 0; sh < 64; sh += bits) {
            uint64_t e1 = (a >> sh) & mask, e2 = (b >> sh) & mask;
            bool res;
            if (bits == 32) {
                float x = fp_f32(e1), y = fp_f32(e2);
                res = (op == 0) ? (x == y) : ((op == 1) ? (x >= y) : (x > y));
            } else {
                double x = fp_f64(e1), y = fp_f64(e2);
                res = (op == 0) ? (x == y) : ((op == 1) ? (x >= y) : (x > y));
            }
            if (res) out |= mask << sh;
        }
        return out;
    };
    uint64_t lo = one(c->v[rn], c->v[rm]);
    uint64_t hi = q ? one(c->vhi[rn], c->vhi[rm]) : 0;
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}
inline void vec_fp_misc(Context* c, unsigned rd, unsigned rn, unsigned bits,
                        bool q, int op) {
    uint64_t mask = vec_elem_mask(bits);
    uint64_t sign = 1ULL << (bits - 1);
    auto one = [&](uint64_t a) -> uint64_t {
        uint64_t out = 0;
        for (unsigned sh = 0; sh < 64; sh += bits) {
            uint64_t e = (a >> sh) & mask;
            uint64_t r;
            switch (op) {
                case 0: r = e & ~sign; break;                       // fabs
                case 1: r = e ^ sign; break;                        // fneg
                case 2: {                                           // fsqrt
                    if (bits == 32) r = fp_f32b(std::sqrt(fp_f32(e)));
                    else r = fp_f64b(std::sqrt(fp_f64(e)));
                    break;
                }
                case 3:                                             // fcvtzs
                    r = fp_int_op(0, 3, e, bits == 64 ? 1 : 0, bits == 64 ? 1 : 0);
                    break;
                default:                                            // fcvtzu
                    r = fp_int_op(1, 3, e, bits == 64 ? 1 : 0, bits == 64 ? 1 : 0);
                    break;
            }
            out |= (r & mask) << sh;
        }
        return out;
    };
    uint64_t lo = one(c->v[rn]);
    uint64_t hi = q ? one(c->vhi[rn]) : 0;
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}
inline void vec_ldst_multi(Context* c, unsigned rt, uint64_t addr, unsigned bits,
                           bool q, unsigned nregs, bool is_load, unsigned nstruct = 1) {
    unsigned esize = bits / 8;
    unsigned per = (8u << (q ? 1 : 0)) / esize;
    uint64_t emask = vec_elem_mask(bits);
    if (nstruct <= 1) {
        uint64_t offs = 0;
        for (unsigned r = 0; r < nregs; ++r) {
            unsigned reg = (rt + r) & 31;
            if (is_load) {
                uint64_t lo = 0, hi = 0;
                for (unsigned e = 0; e < per; ++e) {
                    uint64_t val = c->read(addr + offs, esize);
                    unsigned bitpos = e * bits;
                    if (bitpos < 64) lo |= (val & emask) << bitpos;
                    else hi |= (val & emask) << (bitpos - 64);
                    offs += esize;
                }
                c->v[reg] = lo;
                c->vhi[reg] = q ? hi : 0;
            } else {
                for (unsigned e = 0; e < per; ++e) {
                    unsigned bitpos = e * bits;
                    uint64_t val = (bitpos < 64) ? ((c->v[reg] >> bitpos) & emask)
                                                 : ((c->vhi[reg] >> (bitpos - 64)) & emask);
                    c->write(addr + offs, val, esize);
                    offs += esize;
                }
            }
        }
        return;
    }
    if (is_load) {
        for (unsigned r = 0; r < nregs; ++r) {
            unsigned reg = (rt + r) & 31;
            c->v[reg] = 0;
            c->vhi[reg] = 0;
        }
    }
    for (unsigned e = 0; e < per; ++e) {
        for (unsigned r = 0; r < nregs; ++r) {
            unsigned reg = (rt + r) & 31;
            uint64_t offs = ((uint64_t)e * nregs + r) * esize;
            unsigned bitpos = e * bits;
            if (is_load) {
                uint64_t val = c->read(addr + offs, esize) & emask;
                if (bitpos < 64) c->v[reg] |= val << bitpos;
                else c->vhi[reg] |= val << (bitpos - 64);
            } else {
                uint64_t val = (bitpos < 64) ? ((c->v[reg] >> bitpos) & emask)
                                             : ((c->vhi[reg] >> (bitpos - 64)) & emask);
                c->write(addr + offs, val, esize);
            }
        }
    }
}
inline void vec_ldst_rep(Context* c, unsigned rt, uint64_t addr, unsigned bits,
                         bool q, unsigned nregs) {
    unsigned esize = bits / 8;
    for (unsigned r = 0; r < nregs; ++r) {
        uint64_t val = c->read(addr + (uint64_t)r * esize, esize);
        vec_dup(c, (rt + r) & 31, val, bits, q);
    }
}

inline void vec_shift_reg(Context* c, unsigned rd, unsigned rn, unsigned rm,
                          unsigned bits, bool q, bool is_unsigned) {
    uint64_t mask = vec_elem_mask(bits);
    auto one = [&](uint64_t a, uint64_t b) -> uint64_t {
        uint64_t out = 0;
        for (unsigned sh = 0; sh < 64; sh += bits) {
            uint64_t x = (a >> sh) & mask;
            int shift = (int)(int8_t)((b >> sh) & 0xFF);
            uint64_t r;
            if (shift >= 0) {
                r = shift >= 64 ? 0 : ((x << shift) & mask);
            } else {
                unsigned rs = (unsigned)(-shift);
                if (rs >= 64) r = (!is_unsigned && vec_sext(x, bits) < 0) ? mask : 0;
                else if (is_unsigned) r = x >> rs;
                else r = (uint64_t)(vec_sext(x, bits) >> rs) & mask;
            }
            out |= (r & mask) << sh;
        }
        return out;
    };
    uint64_t lo = one(c->v[rn], c->v[rm]);
    uint64_t hi = q ? one(c->vhi[rn], c->vhi[rm]) : 0;
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}
inline void vec_shift_long(Context* c, unsigned rd, unsigned rn, unsigned bits,
                           bool part, unsigned shift, bool is_unsigned) {
    uint64_t src = part ? c->vhi[rn] : c->v[rn];
    unsigned esize = bits, dsize = bits * 2;
    unsigned elements = 64 / esize;
    uint64_t emask = vec_elem_mask(esize), dmask = vec_elem_mask(dsize);
    uint64_t lo = 0, hi = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t ev = (src >> (e * esize)) & emask;
        uint64_t v = is_unsigned ? ev : ((uint64_t)vec_sext(ev, esize) & dmask);
        uint64_t r = (v << shift) & dmask;
        unsigned bp = e * dsize;
        if (bp < 64) lo |= r << bp;
        else hi |= r << (bp - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}

inline void vec_across(Context* c, unsigned rd, unsigned rn, unsigned bits,
                       bool q, int op) {
    unsigned esize = bits;
    unsigned elements = (64u << (q ? 1 : 0)) / esize;
    uint64_t emask = vec_elem_mask(esize);
    uint64_t acc = 0;
    bool has = false;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t val = (e * esize < 64)
            ? ((c->v[rn] >> (e * esize)) & emask)
            : ((c->vhi[rn] >> (e * esize - 64)) & emask);
        if (op == 0 || op == 5 || op == 6) {                 // sums
            uint64_t term = (op == 6) ? val : (uint64_t)vec_sext(val, esize);
            acc += term;
        } else {
            bool is_unsigned = (op == 3 || op == 4);
            bool is_min = (op == 2 || op == 4);
            if (!has) { acc = val; has = true; continue; }
            bool take;
            if (is_unsigned) take = is_min ? (val < acc) : (val > acc);
            else {
                int64_t a = vec_sext(acc, esize), b = vec_sext(val, esize);
                take = is_min ? (b < a) : (b > a);
            }
            if (take) acc = val;
        }
    }
    unsigned dbits = (op >= 5) ? esize * 2 : esize;
    c->v[rd] = acc & vec_elem_mask(dbits);
    c->vhi[rd] = 0;
}

inline uint64_t vec_pair_lane(uint64_t lo, uint64_t hi, unsigned bits, unsigned idx) {
    unsigned shift = idx * bits;
    uint64_t mask = vec_elem_mask(bits);
    if (shift < 64) return (lo >> shift) & mask;
    return (hi >> (shift - 64)) & mask;
}
inline void vec_perm(Context* c, unsigned rd, unsigned rn, unsigned rm,
                     unsigned bits, bool q, int op) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    uint64_t mask = vec_elem_mask(bits);
    bool part = (op & 1) != 0;
    uint64_t lo = 0, hi = 0;
    auto put = [&](unsigned idx, uint64_t val) {
        unsigned shift = idx * bits;
        if (shift < 64) lo |= (val & mask) << shift;
        else hi |= (val & mask) << (shift - 64);
    };
    auto get = [&](unsigned idx) -> uint64_t {
        if (idx < elements) return vec_pair_lane(c->v[rn], c->vhi[rn], bits, idx);
        return vec_pair_lane(c->v[rm], c->vhi[rm], bits, idx - elements);
    };
    if (op <= 1) {  // zip1 / zip2
        unsigned pairs = elements / 2, base = part ? pairs : 0;
        for (unsigned p = 0; p < pairs; ++p) {
            put(2 * p, vec_pair_lane(c->v[rn], c->vhi[rn], bits, base + p));
            put(2 * p + 1, vec_pair_lane(c->v[rm], c->vhi[rm], bits, base + p));
        }
    } else if (op <= 3) {  // uzp1 / uzp2
        for (unsigned e = 0; e < elements; ++e) put(e, get(2 * e + (part ? 1 : 0)));
    } else {  // trn1 / trn2
        unsigned pairs = elements / 2;
        for (unsigned p = 0; p < pairs; ++p) {
            put(2 * p, vec_pair_lane(c->v[rn], c->vhi[rn], bits, 2 * p + (part ? 1 : 0)));
            put(2 * p + 1, vec_pair_lane(c->v[rm], c->vhi[rm], bits, 2 * p + (part ? 1 : 0)));
        }
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
inline void vec_addp(Context* c, unsigned rd, unsigned rn, unsigned rm,
                     unsigned bits, bool q) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    uint64_t mask = vec_elem_mask(bits);
    uint64_t lo = 0, hi = 0;
    auto get = [&](unsigned idx) -> uint64_t {
        if (idx < elements) return vec_pair_lane(c->v[rn], c->vhi[rn], bits, idx);
        return vec_pair_lane(c->v[rm], c->vhi[rm], bits, idx - elements);
    };
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t val = (get(2 * e) + get(2 * e + 1)) & mask;
        unsigned shift = e * bits;
        if (shift < 64) lo |= val << shift;
        else hi |= val << (shift - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
inline void vec_dot_idx(Context* c, unsigned rd, unsigned rn, unsigned rm,
                        bool q, bool is_signed, unsigned index) {
    unsigned nout = q ? 4u : 2u;
    auto byte_at = [&](uint64_t lo, uint64_t hi, unsigned pos) -> uint8_t {
        if (pos < 8) return (uint8_t)((lo >> (8 * pos)) & 0xFF);
        return (uint8_t)((hi >> (8 * (pos - 8))) & 0xFF);
    };
    uint64_t vn_lo = c->v[rn], vn_hi = c->vhi[rn];
    uint64_t vm_lo = c->v[rm], vm_hi = c->vhi[rm];
    uint64_t vd_lo = c->v[rd], vd_hi = c->vhi[rd];
    unsigned base = index * 4u;
    for (unsigned i = 0; i < nout; ++i) {
        uint32_t cur = (i < 2) ? (uint32_t)((vd_lo >> (32 * i)) & 0xFFFFFFFFu)
                                : (uint32_t)((vd_hi >> (32 * (i - 2))) & 0xFFFFFFFFu);
        int32_t acc = (int32_t)cur;
        int32_t sum = 0;
        for (unsigned k = 0; k < 4; ++k) {
            unsigned pos = i * 4 + k;
            int32_t a = is_signed ? (int32_t)(int8_t)byte_at(vn_lo, vn_hi, pos)
                                    : (int32_t)byte_at(vn_lo, vn_hi, pos);
            int32_t b = is_signed ? (int32_t)(int8_t)byte_at(vm_lo, vm_hi, base + k)
                                    : (int32_t)byte_at(vm_lo, vm_hi, base + k);
            sum += a * b;
        }
        acc += sum;
        uint64_t uacc = (uint64_t)(uint32_t)acc;
        if (i < 2) {
            vd_lo &= ~(0xFFFFFFFFULL << (32 * i));
            vd_lo |= uacc << (32 * i);
        } else {
            vd_hi &= ~(0xFFFFFFFFULL << (32 * (i - 2)));
            vd_hi |= uacc << (32 * (i - 2));
        }
    }
    c->v[rd] = vd_lo;
    c->vhi[rd] = q ? vd_hi : 0;
}
inline void vec_dot(Context* c, unsigned rd, unsigned rn, unsigned rm,
                    bool q, bool is_signed) {
    unsigned nout = q ? 4u : 2u;
    auto byte_at = [&](uint64_t lo, uint64_t hi, unsigned pos) -> uint8_t {
        if (pos < 8) return (uint8_t)((lo >> (8 * pos)) & 0xFF);
        return (uint8_t)((hi >> (8 * (pos - 8))) & 0xFF);
    };
    uint64_t vn_lo = c->v[rn], vn_hi = c->vhi[rn];
    uint64_t vm_lo = c->v[rm], vm_hi = c->vhi[rm];
    uint64_t vd_lo = c->v[rd], vd_hi = c->vhi[rd];
    for (unsigned i = 0; i < nout; ++i) {
        uint32_t cur = (i < 2) ? (uint32_t)((vd_lo >> (32 * i)) & 0xFFFFFFFFu)
                                : (uint32_t)((vd_hi >> (32 * (i - 2))) & 0xFFFFFFFFu);
        int32_t acc = (int32_t)cur;
        int32_t sum = 0;
        for (unsigned k = 0; k < 4; ++k) {
            unsigned pos = i * 4 + k;
            int32_t a = is_signed ? (int32_t)(int8_t)byte_at(vn_lo, vn_hi, pos)
                                    : (int32_t)byte_at(vn_lo, vn_hi, pos);
            int32_t b = is_signed ? (int32_t)(int8_t)byte_at(vm_lo, vm_hi, pos)
                                    : (int32_t)byte_at(vm_lo, vm_hi, pos);
            sum += a * b;
        }
        acc += sum;
        uint64_t uacc = (uint64_t)(uint32_t)acc;
        if (i < 2) {
            vd_lo &= ~(0xFFFFFFFFULL << (32 * i));
            vd_lo |= uacc << (32 * i);
        } else {
            vd_hi &= ~(0xFFFFFFFFULL << (32 * (i - 2)));
            vd_hi |= uacc << (32 * (i - 2));
        }
    }
    c->v[rd] = vd_lo;
    c->vhi[rd] = q ? vd_hi : 0;
}
inline void vec_ext(Context* c, unsigned rd, unsigned rn, unsigned rm,
                    bool q, unsigned imm4) {
    unsigned nbytes = q ? 16 : 8;
    uint64_t lo = 0, hi = 0;
    for (unsigned i = 0; i < nbytes; ++i) {
        unsigned idx = (i + imm4) % (2 * nbytes);
        uint8_t byte = (idx < nbytes) ? (uint8_t)((c->v[rn] >> (8 * idx)) & 0xFF)
                                      : (uint8_t)((c->v[rm] >> (8 * (idx - nbytes))) & 0xFF);
        if (i < 8) lo |= (uint64_t)byte << (8 * i);
        else hi |= (uint64_t)byte << (8 * (i - 8));
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
static const uint8_t AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

inline uint8_t aes_gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1) p ^= a;
        bool hi = (a & 0x80) != 0;
        a <<= 1;
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

inline uint8_t aes_inv_sbox_byte(uint8_t x) {
    static uint8_t t[256];
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 256; ++i) t[AES_SBOX[i]] = (uint8_t)i;
        init = true;
    }
    return t[x];
}

inline void aes_sub_bytes(uint8_t s[16]) { for (int i=0;i<16;++i) s[i]=AES_SBOX[s[i]]; }
inline void aes_inv_sub_bytes(uint8_t s[16]) { for (int i=0;i<16;++i) s[i]=aes_inv_sbox_byte(s[i]); }
inline void aes_shift_rows(uint8_t s[16]) {
    uint8_t t[16];
    for (int r=0;r<4;++r) for (int c=0;c<4;++c) t[r+4*c] = s[r+4*((c+r)%4)];
    std::memcpy(s, t, 16);
}
inline void aes_inv_shift_rows(uint8_t s[16]) {
    uint8_t t[16];
    for (int r=0;r<4;++r) for (int c=0;c<4;++c) t[r+4*c] = s[r+4*((c-r+4)%4)];
    std::memcpy(s, t, 16);
}
inline void aes_mix_columns(uint8_t s[16]) {
    for (int c=0;c<4;++c) {
        uint8_t a=s[0+4*c], b=s[1+4*c], cc=s[2+4*c], d=s[3+4*c];
        s[0+4*c] = aes_gmul(a,2)^aes_gmul(b,3)^cc^d;
        s[1+4*c] = a^aes_gmul(b,2)^aes_gmul(cc,3)^d;
        s[2+4*c] = a^b^aes_gmul(cc,2)^aes_gmul(d,3);
        s[3+4*c] = aes_gmul(a,3)^b^cc^aes_gmul(d,2);
    }
}
inline void aes_inv_mix_columns(uint8_t s[16]) {
    for (int c=0;c<4;++c) {
        uint8_t a=s[0+4*c], b=s[1+4*c], cc=s[2+4*c], d=s[3+4*c];
        s[0+4*c] = aes_gmul(a,14)^aes_gmul(b,11)^aes_gmul(cc,13)^aes_gmul(d,9);
        s[1+4*c] = aes_gmul(a,9)^aes_gmul(b,14)^aes_gmul(cc,11)^aes_gmul(d,13);
        s[2+4*c] = aes_gmul(a,13)^aes_gmul(b,9)^aes_gmul(cc,14)^aes_gmul(d,11);
        s[3+4*c] = aes_gmul(a,11)^aes_gmul(b,13)^aes_gmul(cc,9)^aes_gmul(d,14);
    }
}

inline void vec_aes(Context* c, unsigned rd, unsigned rn, unsigned op) {
    uint8_t st[16];
    uint64_t src = (op <= 1) ? c->v[rd] : c->v[rn];
    uint64_t srchi = (op <= 1) ? c->vhi[rd] : c->vhi[rn];
    for (int i=0;i<8;++i) st[i] = (uint8_t)((src >> (8*i)) & 0xFF);
    for (int i=0;i<8;++i) st[8+i] = (uint8_t)((srchi >> (8*i)) & 0xFF);
    if (op == 0) { // aese: state=Vd, key=Vn
        aes_sub_bytes(st);
        aes_shift_rows(st);
        aes_mix_columns(st);
        uint64_t klo = c->v[rn], khi = c->vhi[rn];
        uint8_t key[16];
        for (int i=0;i<8;++i) key[i]=(uint8_t)((klo>>(8*i))&0xFF);
        for (int i=0;i<8;++i) key[8+i]=(uint8_t)((khi>>(8*i))&0xFF);
        for (int i=0;i<16;++i) st[i] ^= key[i];
    } else if (op == 1) { // aesd
        aes_inv_sub_bytes(st);
        aes_inv_shift_rows(st);
        aes_inv_mix_columns(st);
        uint64_t klo = c->v[rn], khi = c->vhi[rn];
        uint8_t key[16];
        for (int i=0;i<8;++i) key[i]=(uint8_t)((klo>>(8*i))&0xFF);
        for (int i=0;i<8;++i) key[8+i]=(uint8_t)((khi>>(8*i))&0xFF);
        for (int i=0;i<16;++i) st[i] ^= key[i];
    } else if (op == 2) { // aesmc
        aes_mix_columns(st);
    } else { // aesimc
        aes_inv_mix_columns(st);
    }
    uint64_t rlo=0, rhi=0;
    for (int i=0;i<8;++i) rlo |= (uint64_t)st[i] << (8*i);
    for (int i=0;i<8;++i) rhi |= (uint64_t)st[8+i] << (8*i);
    c->v[rd]=rlo;
    c->vhi[rd]=rhi;
}

static inline uint32_t sha_rol32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32 - n));
}
static inline uint32_t sha_ror32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}

static inline void sha_load_words(Context* c, unsigned reg, uint32_t w[4]) {
    uint64_t lo = c->v[reg], hi = c->vhi[reg];
    w[0] = (uint32_t)(lo & 0xFFFFFFFFu);
    w[1] = (uint32_t)((lo >> 32) & 0xFFFFFFFFu);
    w[2] = (uint32_t)(hi & 0xFFFFFFFFu);
    w[3] = (uint32_t)((hi >> 32) & 0xFFFFFFFFu);
}
static inline void sha_store_words(Context* c, unsigned reg, const uint32_t w[4]) {
    c->v[reg] = (uint64_t)w[0] | ((uint64_t)w[1] << 32);
    c->vhi[reg] = (uint64_t)w[2] | ((uint64_t)w[3] << 32);
}

inline void vec_sha(Context* c, unsigned rd, unsigned rn, unsigned rm, unsigned op) {
    uint32_t x[4], y[4], w[4];
    if (op == 7) { // sha1h
        sha_load_words(c, rn, x);
        uint32_t r = sha_rol32(x[0], 30);
        c->v[rd] = r;
        c->vhi[rd] = 0;
        return;
    }
    if (op == 8) { // sha1su1
        sha_load_words(c, rd, x);
        // t = elems(d ^ (n >> 32))
        uint32_t nwords[4];
        sha_load_words(c, rn, nwords);
        uint32_t t[4];
        for (int i = 0; i < 4; ++i) {
            uint32_t nw = (i < 3) ? nwords[i + 1] : 0; // n >> 32 shifts words down by one
            t[i] = x[i] ^ nw;
        }
        uint32_t r[4];
        for (int i = 0; i < 4; ++i) r[i] = sha_rol32(t[i], 1);
        r[3] ^= sha_rol32(t[0], 2);
        sha_store_words(c, rd, r);
        return;
    }
    if (op == 9) { // sha256su0
        sha_load_words(c, rd, x); // d
        sha_load_words(c, rn, y); // n
        // t = elems((n low) << 96 | d >> 32)
        uint32_t t[4];
        t[0] = x[1]; t[1] = x[2]; t[2] = x[3]; t[3] = y[0];
        uint32_t res[4];
        for (int i = 0; i < 4; ++i) {
            uint32_t v = t[i];
            uint32_t s = sha_ror32(v, 7) ^ sha_ror32(v, 18) ^ (v >> 3);
            res[i] = s + x[i];
        }
        sha_store_words(c, rd, res);
        return;
    }
    sha_load_words(c, rd, x);
    sha_load_words(c, rn, y);
    sha_load_words(c, rm, w);
    if (op == 0 || op == 1 || op == 2) { // sha1c/p/m
        uint32_t (*f)(uint32_t,uint32_t,uint32_t) = nullptr;
        if (op == 0) f = [](uint32_t a, uint32_t b, uint32_t cc){ return ((b ^ cc) & a) ^ cc; }; // choose a? choose(x,y,z)=((y^z)&x)^z; here f(x[1],x[2],x[3])
        if (op == 1) f = [](uint32_t a, uint32_t b, uint32_t cc){ return a ^ b ^ cc; };
        if (op == 2) f = [](uint32_t a, uint32_t b, uint32_t cc){ return (a & b) | ((a | b) & cc); };
        uint32_t e = y[0];
        uint32_t a[4] = {x[0], x[1], x[2], x[3]};
        for (int i = 0; i < 4; ++i) {
            uint32_t t = f(a[1], a[2], a[3]);
            e = e + sha_rol32(a[0], 5) + t + w[i];
            a[1] = sha_rol32(a[1], 30);
            uint32_t na[4] = {e, a[0], a[1], a[2]};
            uint32_t ne = a[3];
            for (int j = 0; j < 4; ++j) a[j] = na[j];
            e = ne;
        }
        sha_store_words(c, rd, a);
        return;
    }
    if (op == 3) { // sha1su0
        // ((n low) << 64 | d high) ^ d ^ m
        uint64_t dlo = c->v[rd], dhi = c->vhi[rd];
        uint64_t nlo = c->v[rn];
        uint64_t mlo = c->v[rm], mhi = c->vhi[rm];
        uint64_t rlo = dlo ^ mlo;
        uint64_t rhi = (nlo ^ dhi ^ mhi);
        c->v[rd] = rlo;
        c->vhi[rd] = rhi;
        return;
    }
    if (op == 4 || op == 5) { // sha256h / h2
        // x=abcd, y=efgh
        uint32_t abcd[4], efgh[4];
        if (op == 4) { for(int i=0;i<4;++i)abcd[i]=x[i]; for(int i=0;i<4;++i)efgh[i]=y[i]; }
        else { for(int i=0;i<4;++i)abcd[i]=y[i]; for(int i=0;i<4;++i)efgh[i]=x[i]; } // sha256h2: x=Vn (d? Actually sha256h2(d,n,m): sha256hash(n,d,m,false): x=abcd=n, y=efgh=d)
        // Wait our x from rd, y from rn. For sha256h: x=rd, y=rn. For h2: should x=rn, y=rd.
        auto sigma0 = [](uint32_t v){ return sha_ror32(v,2)^sha_ror32(v,13)^sha_ror32(v,22); };
        auto sigma1 = [](uint32_t v){ return sha_ror32(v,6)^sha_ror32(v,11)^sha_ror32(v,25); };
        auto choose = [](uint32_t a,uint32_t b,uint32_t c){ return ((b^c)&a)^c; };
        auto majority = [](uint32_t a,uint32_t b,uint32_t c){ return (a&b)|((a|b)&c); };
        uint32_t X[4] = {abcd[0],abcd[1],abcd[2],abcd[3]};
        uint32_t Y[4] = {efgh[0],efgh[1],efgh[2],efgh[3]};
        for (int i=0;i<4;++i) {
            uint32_t chs = choose(Y[0],Y[1],Y[2]);
            uint32_t maj = majority(X[0],X[1],X[2]);
            uint32_t t = Y[3] + sigma1(Y[0]) + chs + w[i];
            X[3] = t + X[3];
            Y[3] = t + sigma0(X[0]) + maj;
            // rotate
            uint32_t nX[4] = {Y[3], X[0], X[1], X[2]};
            uint32_t nY[4] = {X[3], Y[0], Y[1], Y[2]};
            for (int j=0;j<4;++j){X[j]=nX[j];Y[j]=nY[j];}
        }
        if (op == 4) sha_store_words(c, rd, X);
        else sha_store_words(c, rd, Y);
        return;
    }
    if (op == 6) { // sha256su1
        sha_load_words(c, rd, x);
        sha_load_words(c, rn, y);
        sha_load_words(c, rm, w);
        // t0 = elems((m low) << 96 | n >> 32)
        uint32_t t0[4];
        t0[0] = y[1]; t0[1] = y[2]; t0[2] = y[3]; t0[3] = w[0];
        auto s1 = [](uint32_t v){ return sha_ror32(v,17)^sha_ror32(v,19)^(v>>10); };
        // t1 = elems(m >> 64) => w[2],w[3]
        uint32_t r[4];
        r[0] = s1(w[2]) + x[0] + t0[0];
        r[1] = s1(w[3]) + x[1] + t0[1];
        r[2] = s1(r[0]) + x[2] + t0[2];
        r[3] = s1(r[1]) + x[3] + t0[3];
        sha_store_words(c, rd, r);
        return;
    }
}

inline void vec_tbl(Context* c, unsigned rd, unsigned rn, unsigned rm,
                    bool q, unsigned nregs, bool is_tbx) {
    unsigned nbytes = q ? 16 : 8;
    std::vector<uint8_t> table;
    table.reserve(nregs * 16);
    for (unsigned r = 0; r < nregs; ++r) {
        unsigned reg = (rn + r) & 31;
        uint64_t lo = c->v[reg], hi = c->vhi[reg];
        for (unsigned b = 0; b < 8; ++b) table.push_back((uint8_t)((lo >> (8 * b)) & 0xFF));
        for (unsigned b = 0; b < 8; ++b) table.push_back((uint8_t)((hi >> (8 * b)) & 0xFF));
    }
    uint64_t in_lo = c->v[rm], in_hi = c->vhi[rm];
    uint64_t old_lo = c->v[rd], old_hi = c->vhi[rd];
    uint64_t out_lo = 0, out_hi = 0;
    unsigned table_size = (unsigned)table.size();
    for (unsigned i = 0; i < nbytes; ++i) {
        uint8_t idx = (i < 8) ? (uint8_t)((in_lo >> (8 * i)) & 0xFF)
                               : (uint8_t)((in_hi >> (8 * (i - 8))) & 0xFF);
        uint8_t val = 0;
        bool in_range = idx < table_size;
        if (in_range) val = table[idx];
        else if (is_tbx) val = (i < 8) ? (uint8_t)((old_lo >> (8 * i)) & 0xFF)
                                        : (uint8_t)((old_hi >> (8 * (i - 8))) & 0xFF);
        if (i < 8) out_lo |= (uint64_t)val << (8 * i);
        else out_hi |= (uint64_t)val << (8 * (i - 8));
    }
    c->v[rd] = out_lo;
    c->vhi[rd] = q ? out_hi : 0;
}
inline void vec_lane_ldst(Context* c, unsigned rt, uint64_t addr, unsigned bits,
                          unsigned index, bool q, bool is_load) {
    (void)q;
    unsigned esize = bits / 8;
    if (is_load) {
        uint64_t val = c->read(addr, esize);
        vec_ins_gpr(c, rt, val, bits, index);
    } else {
        uint64_t val = vec_pair_lane(c->v[rt], c->vhi[rt], bits, index);
        c->write(addr, val, esize);
    }
}

inline uint64_t fp_minmax_scalar(uint64_t a, uint64_t b, unsigned bits, int op) {
    bool is_max = (op == 0 || op == 1);
    bool number = (op == 1 || op == 3);
    if (bits == 32) {
        float x = fp_f32(a), y = fp_f32(b);
        bool an = std::isnan(x), bn = std::isnan(y);
        if (an || bn) {
            if (number) {
                if (!an) return fp_f32b(x);
                if (!bn) return fp_f32b(y);
            }
            return 0x7FC00000ULL;
        }
        if (x == 0.0f && y == 0.0f) {
            bool neg = is_max ? (std::signbit(x) && std::signbit(y))
                              : (std::signbit(x) || std::signbit(y));
            return neg ? 0x80000000ULL : 0ULL;
        }
        bool px = is_max ? (x > y) : (x < y);
        return px ? fp_f32b(x) : fp_f32b(y);
    }
    double x = fp_f64(a), y = fp_f64(b);
    bool an = std::isnan(x), bn = std::isnan(y);
    if (an || bn) {
        if (number) {
            if (!an) return fp_f64b(x);
            if (!bn) return fp_f64b(y);
        }
        return 0x7FF8000000000000ULL;
    }
    if (x == 0.0 && y == 0.0) {
        bool neg = is_max ? (std::signbit(x) && std::signbit(y))
                          : (std::signbit(x) || std::signbit(y));
        return neg ? 0x8000000000000000ULL : 0ULL;
    }
    bool px = is_max ? (x > y) : (x < y);
    return px ? fp_f64b(x) : fp_f64b(y);
}
inline void vec_fp_minmax(Context* c, unsigned rd, unsigned rn, unsigned rm,
                          unsigned bits, bool q, int op) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    uint64_t lo = 0, hi = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t val = fp_minmax_scalar(vec_pair_lane(c->v[rn], c->vhi[rn], bits, e),
                                        vec_pair_lane(c->v[rm], c->vhi[rm], bits, e), bits, op);
        val &= vec_elem_mask(bits);
        unsigned shift = e * bits;
        if (shift < 64) lo |= val << shift; else hi |= val << (shift - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
inline void vec_fcadd(Context* c, unsigned rd, unsigned rn, unsigned rm,
                      bool q, unsigned bits, unsigned rot) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    unsigned pairs = elements / 2;
    uint64_t dlo = c->v[rd], dhi = c->vhi[rd];
    uint64_t nlo = c->v[rn], nhi = c->vhi[rn];
    uint64_t mlo = c->v[rm], mhi = c->vhi[rm];
    auto rd_lane = [&](unsigned e) -> uint64_t {
        unsigned shift = (e % (64u / bits)) * bits;
        if (e < (64u / bits)) return (dlo >> shift) & vec_elem_mask(bits);
        return (dhi >> shift) & vec_elem_mask(bits);
    };
    auto rn_lane = [&](unsigned e) -> uint64_t {
        unsigned shift = (e % (64u / bits)) * bits;
        if (e < (64u / bits)) return (nlo >> shift) & vec_elem_mask(bits);
        return (nhi >> shift) & vec_elem_mask(bits);
    };
    auto rm_lane = [&](unsigned e) -> uint64_t {
        unsigned shift = (e % (64u / bits)) * bits;
        if (e < (64u / bits)) return (mlo >> shift) & vec_elem_mask(bits);
        return (mhi >> shift) & vec_elem_mask(bits);
    };
    auto wr_lane = [&](unsigned e, uint64_t val) {
        unsigned per = 64u / bits;
        unsigned shift = (e % per) * bits;
        if (e < per) {
            dlo &= ~(vec_elem_mask(bits) << shift);
            dlo |= (val & vec_elem_mask(bits)) << shift;
        } else {
            dhi &= ~(vec_elem_mask(bits) << shift);
            dhi |= (val & vec_elem_mask(bits)) << shift;
        }
    };
    for (unsigned p = 0; p < pairs; ++p) {
        unsigned i0 = p * 2, i1 = p * 2 + 1;
        if (bits == 32) {
            float a = fp_f32(rn_lane(i0)), b = fp_f32(rn_lane(i1));
            float cc = fp_f32(rm_lane(i0)), d = fp_f32(rm_lane(i1));
            float real, imag;
            if (rot == 0) { real = a - d; imag = b + cc; }
            else { real = a + d; imag = b - cc; }
            wr_lane(i0, fp_f32b(real));
            wr_lane(i1, fp_f32b(imag));
        } else {
            double a = fp_f64(rn_lane(i0)), b = fp_f64(rn_lane(i1));
            double cc = fp_f64(rm_lane(i0)), d = fp_f64(rm_lane(i1));
            double real, imag;
            if (rot == 0) { real = a - d; imag = b + cc; }
            else { real = a + d; imag = b - cc; }
            wr_lane(i0, fp_f64b(real));
            wr_lane(i1, fp_f64b(imag));
        }
    }
    c->v[rd] = dlo;
    c->vhi[rd] = q ? dhi : 0;
}
inline void vec_fcmla(Context* c, unsigned rd, unsigned rn, unsigned rm,
                      bool q, unsigned bits, unsigned rot) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    unsigned pairs = elements / 2;
    uint64_t dlo = c->v[rd], dhi = c->vhi[rd];
    uint64_t nlo = c->v[rn], nhi = c->vhi[rn];
    uint64_t mlo = c->v[rm], mhi = c->vhi[rm];
    auto rd_lane = [&](unsigned e) -> uint64_t {
        unsigned shift = (e % (64u / bits)) * bits;
        if (e < (64u / bits)) return (dlo >> shift) & vec_elem_mask(bits);
        return (dhi >> shift) & vec_elem_mask(bits);
    };
    auto rn_lane = [&](unsigned e) -> uint64_t {
        unsigned shift = (e % (64u / bits)) * bits;
        if (e < (64u / bits)) return (nlo >> shift) & vec_elem_mask(bits);
        return (nhi >> shift) & vec_elem_mask(bits);
    };
    auto rm_lane = [&](unsigned e) -> uint64_t {
        unsigned shift = (e % (64u / bits)) * bits;
        if (e < (64u / bits)) return (mlo >> shift) & vec_elem_mask(bits);
        return (mhi >> shift) & vec_elem_mask(bits);
    };
    auto wr_lane = [&](unsigned e, uint64_t val) {
        unsigned per = 64u / bits;
        unsigned shift = (e % per) * bits;
        if (e < per) {
            dlo &= ~(vec_elem_mask(bits) << shift);
            dlo |= (val & vec_elem_mask(bits)) << shift;
        } else {
            dhi &= ~(vec_elem_mask(bits) << shift);
            dhi |= (val & vec_elem_mask(bits)) << shift;
        }
    };
    for (unsigned p = 0; p < pairs; ++p) {
        unsigned i0 = p * 2, i1 = p * 2 + 1;
        if (bits == 32) {
            float a = fp_f32(rn_lane(i0)), b = fp_f32(rn_lane(i1));
            float cc = fp_f32(rm_lane(i0)), d = fp_f32(rm_lane(i1));
            float dr = fp_f32(rd_lane(i0)), di = fp_f32(rd_lane(i1));
            if (rot == 0) { dr += a * cc; di += a * d; }
            else if (rot == 1) { dr -= b * d; di += b * cc; }
            else if (rot == 2) { dr -= a * cc; di -= a * d; }
            else { dr += b * d; di -= b * cc; }
            wr_lane(i0, fp_f32b(dr));
            wr_lane(i1, fp_f32b(di));
        } else {
            double a = fp_f64(rn_lane(i0)), b = fp_f64(rn_lane(i1));
            double cc = fp_f64(rm_lane(i0)), d = fp_f64(rm_lane(i1));
            double dr = fp_f64(rd_lane(i0)), di = fp_f64(rd_lane(i1));
            if (rot == 0) { dr += a * cc; di += a * d; }
            else if (rot == 1) { dr -= b * d; di += b * cc; }
            else if (rot == 2) { dr -= a * cc; di -= a * d; }
            else { dr += b * d; di -= b * cc; }
            wr_lane(i0, fp_f64b(dr));
            wr_lane(i1, fp_f64b(di));
        }
    }
    c->v[rd] = dlo;
    c->vhi[rd] = q ? dhi : 0;
}
inline void vec_fp_cvt_int(Context* c, unsigned rd, unsigned rn,
                           unsigned bits, bool q, bool is_unsigned) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    uint64_t lo = 0, hi = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t raw = vec_pair_lane(c->v[rn], c->vhi[rn], bits, e);
        uint64_t val;
        if (bits == 32) {
            float f = is_unsigned ? (float)(uint32_t)raw : (float)(int32_t)(uint32_t)raw;
            val = fp_f32b(f);
        } else {
            double d = is_unsigned ? (double)raw : (double)(int64_t)raw;
            val = fp_f64b(d);
        }
        unsigned shift = e * bits;
        if (shift < 64) lo |= val << shift; else hi |= val << (shift - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
inline uint64_t fp_rint_scalar(uint64_t a, unsigned bits, int op) {
    if (bits == 32) {
        float x = fp_f32(a);
        switch (op) {
            case 0: return fp_f32b(std::nearbyint(x));
            case 1: return fp_f32b(std::ceil(x));
            case 2: return fp_f32b(std::floor(x));
            case 3: return fp_f32b(std::trunc(x));
            case 4: return fp_f32b(std::round(x));
            default: return fp_f32b(std::nearbyint(x));
        }
    }
    double x = fp_f64(a);
    switch (op) {
        case 0: return fp_f64b(std::nearbyint(x));
        case 1: return fp_f64b(std::ceil(x));
        case 2: return fp_f64b(std::floor(x));
        case 3: return fp_f64b(std::trunc(x));
        case 4: return fp_f64b(std::round(x));
        default: return fp_f64b(std::nearbyint(x));
    }
}
inline void vec_fp_rint(Context* c, unsigned rd, unsigned rn,
                        unsigned bits, bool q, int op) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    uint64_t lo = 0, hi = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t val = fp_rint_scalar(vec_pair_lane(c->v[rn], c->vhi[rn], bits, e), bits, op);
        val &= vec_elem_mask(bits);
        unsigned shift = e * bits;
        if (shift < 64) lo |= val << shift; else hi |= val << (shift - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
inline void vec_xtn(Context* c, unsigned rd, unsigned rn, unsigned narrow_bits, bool q) {
    unsigned wide_bits = narrow_bits * 2;
    unsigned elements = 64 / narrow_bits;
    uint64_t nmask = vec_elem_mask(narrow_bits);
    uint64_t packed = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t val = vec_pair_lane(c->v[rn], c->vhi[rn], wide_bits, e) & nmask;
        packed |= val << (e * narrow_bits);
    }
    if (q) {
        c->vhi[rd] = packed;
    } else {
        c->v[rd] = packed;
        c->vhi[rd] = 0;
    }
}
inline void vec_shrn(Context* c, unsigned rd, unsigned rn, unsigned narrow_bits,
                     bool q, unsigned shift, bool round) {
    unsigned wide_bits = narrow_bits * 2;
    unsigned elements = 64 / narrow_bits;
    uint64_t nmask = vec_elem_mask(narrow_bits);
    uint64_t packed = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t val = vec_pair_lane(c->v[rn], c->vhi[rn], wide_bits, e);
        uint64_t r = val >> shift;
        if (round) {
            uint64_t rem_mask = (1ULL << shift) - 1;
            if ((val & rem_mask) >= (1ULL << (shift - 1))) ++r;
        }
        packed |= (r & nmask) << (e * narrow_bits);
    }
    if (q) {
        c->vhi[rd] = packed;
    } else {
        c->v[rd] = packed;
        c->vhi[rd] = 0;
    }
}
inline void vec_widen3(Context* c, unsigned rd, unsigned rn, unsigned rm,
                       unsigned narrow_bits, bool q, bool is_signed, int op) {
    unsigned wide_bits = narrow_bits * 2;
    unsigned elements = 64 / narrow_bits;
    uint64_t nmask = vec_elem_mask(narrow_bits);
    uint64_t wmask = vec_elem_mask(wide_bits);
    auto narrow_at = [&](unsigned reg, unsigned idx) -> uint64_t {
        uint64_t half = q ? c->vhi[reg] : c->v[reg];
        return (half >> (idx * narrow_bits)) & nmask;
    };
    uint64_t lo = 0, hi = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t sn = narrow_at(rn, e), sm = narrow_at(rm, e);
        uint64_t old = vec_pair_lane(c->v[rd], c->vhi[rd], wide_bits, e);
        int64_t a_s = vec_sext(sn, narrow_bits), b_s = vec_sext(sm, narrow_bits);
        uint64_t res = 0;
        switch (op) {
            case 0: res = is_signed ? (uint64_t)(a_s + b_s) : (sn + sm); break;
            case 1: res = is_signed ? (uint64_t)(a_s - b_s) : (sn - sm); break;
            case 2: {
                uint64_t w = vec_pair_lane(c->v[rn], c->vhi[rn], wide_bits, e);
                res = is_signed ? (uint64_t)(vec_sext(w, wide_bits) + b_s) : (w + sm);
                break;
            }
            case 3: {
                uint64_t w = vec_pair_lane(c->v[rn], c->vhi[rn], wide_bits, e);
                res = is_signed ? (uint64_t)(vec_sext(w, wide_bits) - b_s) : (w - sm);
                break;
            }
            case 4: res = is_signed ? (uint64_t)(a_s * b_s) : (sn * sm); break;
            case 5: res = is_signed ? (uint64_t)(a_s >= b_s ? a_s - b_s : b_s - a_s)
                                    : (sn >= sm ? sn - sm : sm - sn); break;
            case 6: res = old + (is_signed ? (uint64_t)(a_s >= b_s ? a_s - b_s : b_s - a_s)
                                           : (sn >= sm ? sn - sm : sm - sn)); break;
            case 7: res = old + (is_signed ? (uint64_t)(a_s * b_s) : (sn * sm)); break;
            default: res = old - (is_signed ? (uint64_t)(a_s * b_s) : (sn * sm)); break;
        }
        res &= wmask;
        unsigned shift = e * wide_bits;
        if (shift < 64) lo |= res << shift; else hi |= res << (shift - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}

inline void vec_sat_bin(Context* c, unsigned rd, unsigned rn, unsigned rm,
                        unsigned bits, bool q, int op) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    uint64_t mask = vec_elem_mask(bits);
    int64_t minv, maxv;
    if (bits < 64) { minv = -(1LL << (bits - 1)); maxv = (1LL << (bits - 1)) - 1; }
    else { minv = INT64_MIN; maxv = INT64_MAX; }
    bool is_unsigned = (op & 1) != 0;
    bool is_sub = (op & 2) != 0;
    uint64_t lo = 0, hi = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t a = vec_pair_lane(c->v[rn], c->vhi[rn], bits, e) & mask;
        uint64_t b = vec_pair_lane(c->v[rm], c->vhi[rm], bits, e) & mask;
        uint64_t r;
        if (is_unsigned) {
            if (is_sub) {
                r = (a >= b) ? (a - b) : 0;
            } else {
                uint64_t s = a + b;
                if (bits == 64) r = (s < a) ? ~0ULL : s;
                else r = (s > mask) ? mask : s;
            }
        } else if (bits < 64) {
            int64_t s = is_sub ? (vec_sext(a, bits) - vec_sext(b, bits))
                               : (vec_sext(a, bits) + vec_sext(b, bits));
            if (s < minv) s = minv;
            if (s > maxv) s = maxv;
            r = (uint64_t)s & mask;
        } else {
            int64_t x = (int64_t)a, y = (int64_t)b;
            if (is_sub) {
                if (y < 0 && x > INT64_MAX + y) r = (uint64_t)INT64_MAX;
                else if (y > 0 && x < INT64_MIN + y) r = (uint64_t)INT64_MIN;
                else r = (uint64_t)(x - y);
            } else {
                if (y > 0 && x > INT64_MAX - y) r = (uint64_t)INT64_MAX;
                else if (y < 0 && x < INT64_MIN - y) r = (uint64_t)INT64_MIN;
                else r = (uint64_t)(x + y);
            }
        }
        r &= mask;
        unsigned shift = e * bits;
        if (shift < 64) lo |= r << shift; else hi |= r << (shift - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
inline void vec_suqadd(Context* c, unsigned rd, unsigned rn, unsigned bits, bool q,
                       bool unsigned_acc) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    uint64_t mask = vec_elem_mask(bits);
    int64_t minv, maxv;
    if (bits < 64) { minv = -(1LL << (bits - 1)); maxv = (1LL << (bits - 1)) - 1; }
    else { minv = INT64_MIN; maxv = INT64_MAX; }
    uint64_t lo = 0, hi = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t d = vec_pair_lane(c->v[rd], c->vhi[rd], bits, e) & mask;
        uint64_t s = vec_pair_lane(c->v[rn], c->vhi[rn], bits, e) & mask;
        uint64_t r;
        if (!unsigned_acc) {  // SUQADD: signed accum + unsigned source
            if (bits < 64) {
                int64_t sum = vec_sext(d, bits) + (int64_t)s;
                if (sum > maxv) sum = maxv;
                if (sum < minv) sum = minv;
                r = (uint64_t)sum & mask;
            } else {
                int64_t dv = (int64_t)d;
                if ((int64_t)s >= 0) {
                    int64_t sv = (int64_t)s;
                    int64_t sum = (dv > INT64_MAX - sv) ? INT64_MAX : dv + sv;
                    r = (uint64_t)sum;
                } else {
                    uint64_t thresh = (uint64_t)INT64_MAX - (uint64_t)dv;
                    r = (s > thresh) ? (uint64_t)INT64_MAX : (d + s);
                }
            }
        } else {  // USQADD: unsigned accum + signed source
            if (bits < 64) {
                int64_t sum = (int64_t)d + vec_sext(s, bits);
                if (sum < 0) sum = 0;
                if ((uint64_t)sum > mask) sum = (int64_t)mask;
                r = (uint64_t)sum & mask;
            } else {
                int64_t sv = (int64_t)s;
                if (sv >= 0) {
                    uint64_t sum = d + (uint64_t)sv;
                    r = (sum < d) ? ~0ULL : sum;
                } else {
                    uint64_t mag = 0ULL - (uint64_t)sv;
                    r = (d < mag) ? 0ULL : (d - mag);
                }
            }
        }
        r &= mask;
        unsigned shift = e * bits;
        if (shift < 64) lo |= r << shift; else hi |= r << (shift - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
inline void vec_satnarrow(Context* c, unsigned rd, unsigned rn, unsigned narrow_bits,
                          bool q, int op) {
    unsigned wide_bits = narrow_bits * 2;
    unsigned elements = 64 / narrow_bits;
    uint64_t nmask = vec_elem_mask(narrow_bits);
    int64_t nmin, nmax;
    if (narrow_bits < 64) {
        nmin = -(1LL << (narrow_bits - 1));
        nmax = (1LL << (narrow_bits - 1)) - 1;
    } else { nmin = INT64_MIN; nmax = INT64_MAX; }
    uint64_t packed = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t src = vec_pair_lane(c->v[rn], c->vhi[rn], wide_bits, e);
        uint64_t r;
        if (op == 1) {  // uqxtn: unsigned source clamped to unsigned narrow range
            r = (src > nmask) ? nmask : src;
        } else {
            int64_t sv = vec_sext(src, wide_bits);
            if (op == 2) {  // sqxtun: signed source clamped to unsigned narrow range
                if (sv < 0) r = 0;
                else if ((uint64_t)sv > nmask) r = nmask;
                else r = (uint64_t)sv;
            } else {  // sqxtn: signed source clamped to signed narrow range
                if (sv < nmin) sv = nmin;
                else if (sv > nmax) sv = nmax;
                r = (uint64_t)sv & nmask;
            }
        }
        packed |= (r & nmask) << (e * narrow_bits);
    }
    if (q) {
        c->vhi[rd] = packed;
    } else {
        c->v[rd] = packed;
        c->vhi[rd] = 0;
    }
}
inline void vec_abd(Context* c, unsigned rd, unsigned rn, unsigned rm,
                    unsigned bits, bool q, int op) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    uint64_t mask = vec_elem_mask(bits);
    bool is_unsigned = (op & 1) != 0;
    bool accumulate = (op & 2) != 0;
    uint64_t lo = 0, hi = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t a = vec_pair_lane(c->v[rn], c->vhi[rn], bits, e) & mask;
        uint64_t b = vec_pair_lane(c->v[rm], c->vhi[rm], bits, e) & mask;
        uint64_t diff;
        if (is_unsigned) {
            diff = (a >= b) ? (a - b) : (b - a);
        } else {
            int64_t x = vec_sext(a, bits), y = vec_sext(b, bits);
            diff = ((x >= y) ? (a - b) : (b - a)) & mask;
        }
        uint64_t r = diff;
        if (accumulate) {
            uint64_t old = vec_pair_lane(c->v[rd], c->vhi[rd], bits, e) & mask;
            r = (old + diff) & mask;
        }
        unsigned shift = e * bits;
        if (shift < 64) lo |= r << shift; else hi |= r << (shift - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
inline void vec_fp_pair(Context* c, unsigned rd, unsigned rn, unsigned rm,
                        unsigned bits, bool q, int op) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    uint64_t mask = vec_elem_mask(bits);
    uint64_t lo = 0, hi = 0;
    auto get = [&](unsigned idx) -> uint64_t {
        if (idx < elements) return vec_pair_lane(c->v[rn], c->vhi[rn], bits, idx);
        return vec_pair_lane(c->v[rm], c->vhi[rm], bits, idx - elements);
    };
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t a = get(2 * e), b = get(2 * e + 1), val;
        if (op == 0) {
            if (bits == 32) val = fp_f32b(fp_f32(a) + fp_f32(b));
            else val = fp_f64b(fp_f64(a) + fp_f64(b));
        } else {
            val = fp_minmax_scalar(a, b, bits, op - 1);
        }
        val &= mask;
        unsigned shift = e * bits;
        if (shift < 64) lo |= val << shift; else hi |= val << (shift - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
inline void vec_fp_across(Context* c, unsigned rd, unsigned rn, int op) {
    uint64_t acc = vec_pair_lane(c->v[rn], c->vhi[rn], 32, 0);
    for (unsigned e = 1; e < 4; ++e)
        acc = fp_minmax_scalar(acc, vec_pair_lane(c->v[rn], c->vhi[rn], 32, e), 32, op);
    c->v[rd] = acc & 0xFFFFFFFFULL;
    c->vhi[rd] = 0;
}
inline void vec_fcvtn(Context* c, unsigned rd, unsigned rn, bool q) {
    uint64_t packed = 0;
    for (unsigned e = 0; e < 2; ++e) {
        double d = fp_f64(vec_pair_lane(c->v[rn], c->vhi[rn], 64, e));
        packed |= (uint64_t)fp_f32b((float)d) << (32 * e);
    }
    if (q) {
        c->vhi[rd] = packed;
    } else {
        c->v[rd] = packed;
        c->vhi[rd] = 0;
    }
}
inline void vec_fcvtl(Context* c, unsigned rd, unsigned rn, bool q) {
    uint64_t half = q ? c->vhi[rn] : c->v[rn];
    uint64_t lo = 0, hi = 0;
    for (unsigned e = 0; e < 2; ++e) {
        uint32_t raw = (uint32_t)((half >> (32 * e)) & 0xFFFFFFFFu);
        uint64_t bits = fp_f64b((double)fp_f32(raw));
        if (e == 0) lo = bits; else hi = bits;
    }
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}

inline void vec_halve(Context* c, unsigned rd, unsigned rn, unsigned rm,
                      unsigned bits, bool q, int op) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    uint64_t mask = vec_elem_mask(bits);
    bool is_unsigned = (op & 1) != 0;
    bool is_sub = (op == 4 || op == 5);
    bool rounding = (op == 2 || op == 3);
    uint64_t lo = 0, hi = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t a = vec_pair_lane(c->v[rn], c->vhi[rn], bits, e) & mask;
        uint64_t b = vec_pair_lane(c->v[rm], c->vhi[rm], bits, e) & mask;
        uint64_t r;
        if (bits < 64) {
            int64_t x = is_unsigned ? (int64_t)a : vec_sext(a, bits);
            int64_t y = is_unsigned ? (int64_t)b : vec_sext(b, bits);
            int64_t s;
            if (is_sub) s = (x - y) >> 1;
            else s = (rounding ? (x + y + 1) : (x + y)) >> 1;
            r = (uint64_t)s & mask;
        } else {
            uint64_t aq = a >> 1, bq = b >> 1;
            uint64_t al = a & 1, bl = b & 1;
            if (is_sub) {
                uint64_t v;
                if (is_unsigned) {
                    v = aq - bq - ((al == 0 && bl == 1) ? 1ULL : 0ULL);
                } else {
                    int64_t x = (int64_t)a, y = (int64_t)b;
                    v = (uint64_t)((x >> 1) - (y >> 1) - (((x & 1) == 0 && (y & 1) != 0) ? 1 : 0));
                }
                r = v & mask;
            } else {
                uint64_t carry = rounding ? (al | bl) : (al & bl);
                if (is_unsigned) {
                    r = (aq + bq + carry) & mask;
                } else {
                    int64_t x = (int64_t)a, y = (int64_t)b;
                    r = (uint64_t)((x >> 1) + (y >> 1) + (int64_t)carry) & mask;
                }
            }
        }
        unsigned shift = e * bits;
        if (shift < 64) lo |= r << shift; else hi |= r << (shift - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
inline void vec_pair_long(Context* c, unsigned rd, unsigned rn, unsigned narrow_bits,
                          bool q, int op) {
    unsigned wide_bits = narrow_bits * 2;
    unsigned narrow_count = (64u << (q ? 1 : 0)) / narrow_bits;
    unsigned pairs = narrow_count / 2;
    uint64_t nmask = vec_elem_mask(narrow_bits);
    uint64_t wmask = vec_elem_mask(wide_bits);
    bool is_unsigned = (op & 1) != 0;
    bool accumulate = (op & 2) != 0;
    uint64_t lo = 0, hi = 0;
    for (unsigned e = 0; e < pairs; ++e) {
        uint64_t a = vec_pair_lane(c->v[rn], c->vhi[rn], narrow_bits, 2 * e) & nmask;
        uint64_t b = vec_pair_lane(c->v[rn], c->vhi[rn], narrow_bits, 2 * e + 1) & nmask;
        uint64_t sum = is_unsigned ? (a + b)
                                   : (uint64_t)(vec_sext(a, narrow_bits) + vec_sext(b, narrow_bits));
        sum &= wmask;
        if (accumulate) {
            uint64_t old = vec_pair_lane(c->v[rd], c->vhi[rd], wide_bits, e);
            sum = (old + sum) & wmask;
        }
        unsigned shift = e * wide_bits;
        if (shift < 64) lo |= sum << shift; else hi |= sum << (shift - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
inline void vec_shift_round(Context* c, unsigned rd, unsigned rn, unsigned bits,
                            bool q, unsigned shift, bool is_unsigned) {
    uint64_t mask = vec_elem_mask(bits);
    auto one = [&](uint64_t x) -> uint64_t {
        uint64_t out = 0;
        for (unsigned sh = 0; sh < 64; sh += bits) {
            uint64_t e = (x >> sh) & mask;
            uint64_t r;
            if (shift >= bits) {
                if (is_unsigned) {
                    uint64_t half = 1ULL << (bits - 1);
                    r = (e >= half) ? 1ULL : 0ULL;
                } else {
                    r = 0ULL;
                }
            } else {
                int64_t se = vec_sext(e, bits);
                uint64_t qe = is_unsigned ? (e >> shift) : (uint64_t)(se >> shift);
                uint64_t half = 1ULL << (shift - 1);
                uint64_t rem = e & ((1ULL << shift) - 1);
                r = qe + (rem >= half ? 1ULL : 0ULL);
            }
            out |= (r & mask) << sh;
        }
        return out;
    };
    uint64_t lo = one(c->v[rn]);
    uint64_t hi = q ? one(c->vhi[rn]) : 0;
    c->v[rd] = lo;
    c->vhi[rd] = hi;
}
inline void vec_narrow_high(Context* c, unsigned rd, unsigned rn, unsigned rm,
                            unsigned narrow_bits, bool q, int op) {
    unsigned wide_bits = narrow_bits * 2;
    unsigned elements = 64 / narrow_bits;
    uint64_t nmask = vec_elem_mask(narrow_bits);
    uint64_t wmask = vec_elem_mask(wide_bits);
    bool is_sub = (op == 2 || op == 3);
    bool round = (op == 1 || op == 3);
    uint64_t packed = 0;
    for (unsigned e = 0; e < elements; ++e) {
        uint64_t a = vec_pair_lane(c->v[rn], c->vhi[rn], wide_bits, e) & wmask;
        uint64_t b = vec_pair_lane(c->v[rm], c->vhi[rm], wide_bits, e) & wmask;
        uint64_t v = is_sub ? (a - b) : (a + b);
        if (round) v += 1ULL << (narrow_bits - 1);
        uint64_t r = (v >> narrow_bits) & nmask;
        packed |= r << (e * narrow_bits);
    }
    if (q) {
        c->vhi[rd] = packed;
    } else {
        c->v[rd] = packed;
        c->vhi[rd] = 0;
    }
}
inline void vec_qdmulh(Context* c, unsigned rd, unsigned rn, unsigned rm,
                       unsigned bits, bool q, bool round) {
    unsigned elements = (64u << (q ? 1 : 0)) / bits;
    uint64_t mask = vec_elem_mask(bits);
    int64_t minv = -((int64_t)1 << (bits - 1));
    int64_t maxv = ((int64_t)1 << (bits - 1)) - 1;
    uint64_t lo = 0, hi = 0;
    for (unsigned e = 0; e < elements; ++e) {
        int64_t a = vec_sext(vec_pair_lane(c->v[rn], c->vhi[rn], bits, e), bits);
        int64_t b = vec_sext(vec_pair_lane(c->v[rm], c->vhi[rm], bits, e), bits);
        int64_t r;
        if (bits == 32 && a == -2147483648LL && b == -2147483648LL) {
            r = maxv;
        } else {
            int64_t p = 2 * a * b + (round ? (1LL << (bits - 1)) : 0);
            r = p >> bits;
            if (r < minv) r = minv;
            if (r > maxv) r = maxv;
        }
        uint64_t ur = (uint64_t)r & mask;
        unsigned shift = e * bits;
        if (shift < 64) lo |= ur << shift; else hi |= ur << (shift - 64);
    }
    c->v[rd] = lo;
    c->vhi[rd] = q ? hi : 0;
}
inline uint32_t crc32_op(uint32_t crc, uint64_t val, unsigned bytes, bool castagnoli) {
    uint32_t poly = castagnoli ? 0x82F63B78u : 0xEDB88320u;
    for (unsigned i = 0; i < bytes; ++i) {
        crc ^= (uint32_t)((val >> (8 * i)) & 0xFF);
        for (unsigned b = 0; b < 8; ++b)
            crc = (crc >> 1) ^ ((crc & 1u) ? poly : 0u);
    }
    return crc;
}

inline uint64_t mask_sf(int sf) { return sf ? ~0ULL : 0xFFFFFFFFULL; }
inline uint64_t trunc_sf(uint64_t v, int sf) { return sf ? v : (v & 0xFFFFFFFFULL); }
inline int64_t sext_sf(uint64_t v, int sf) {
    return sf ? (int64_t)v : (int64_t)(int32_t)(uint32_t)v;
}
inline uint64_t sign_extend(uint64_t v, unsigned bits) {
    if (bits >= 64) return v;
    uint64_t m = 1ULL << (bits - 1);
    v &= (1ULL << bits) - 1;
    return (v ^ m) - m;
}

// ---------------------------------------------------------------- arithmetic
inline uint64_t addc_op(uint64_t a, uint64_t b, uint32_t cin, int sf, uint32_t* flags, bool set) {
    uint64_t m = mask_sf(sf);
    a &= m; b &= m;
    uint64_t sum = a + b;
    uint32_t c1 = sf ? (uint32_t)(sum < a) : (uint32_t)((sum >> 32) & 1);
    uint64_t sum2 = sum + cin;
    uint32_t c2 = sf ? (uint32_t)(sum2 < sum) : (uint32_t)((sum2 >> 32) & 1);
    sum = sum2;
    uint64_t r = sf ? sum : (sum & 0xFFFFFFFFULL);
    if (set) {
        uint32_t signbit = sf ? 63u : 31u;
        uint32_t N = (uint32_t)((r >> signbit) & 1);
        uint32_t Z = (r == 0) ? 1 : 0;
        uint32_t C = c1 | c2;
        uint32_t V = (uint32_t)(((~(a ^ b)) & (a ^ r)) >> signbit) & 1;
        *flags = (N << 31) | (Z << 30) | (C << 29) | (V << 28);
    }
    return r;
}
inline uint64_t add_op(uint64_t a, uint64_t b, int sf, uint32_t* flags, bool set) {
    return addc_op(a, b, 0, sf, flags, set);
}
inline uint64_t sub_op(uint64_t a, uint64_t b, int sf, uint32_t* flags, bool set) {
    uint64_t m = mask_sf(sf);
    return addc_op(a, (~b) & m, 1, sf, flags, set);
}
inline uint64_t adc_op(uint64_t a, uint64_t b, int sf, uint32_t* flags, bool set) {
    uint32_t cin = (*flags & FLAG_C) ? 1u : 0u;
    return addc_op(a, b, cin, sf, flags, set);
}
inline uint64_t sbc_op(uint64_t a, uint64_t b, int sf, uint32_t* flags, bool set) {
    uint64_t m = mask_sf(sf);
    uint32_t cin = (*flags & FLAG_C) ? 1u : 0u;
    return addc_op(a, (~b) & m, cin, sf, flags, set);
}

inline uint64_t shift_val(uint64_t v, int type, unsigned amt, int sf) {
    unsigned width = sf ? 64u : 32u;
    v = trunc_sf(v, sf);
    amt &= (sf ? 63u : 31u);
    switch (type) {
        case 0: return trunc_sf(v << amt, sf);                 // LSL
        case 1: return v >> amt;                               // LSR
        case 2: return trunc_sf((uint64_t)(sext_sf(v, sf) >> amt), sf); // ASR
        default: {                                             // ROR
            if (amt == 0) return v;
            uint64_t m = mask_sf(sf);
            v &= m;
            return ((v >> amt) | (v << (width - amt))) & m;
        }
    }
}
inline uint64_t extend_val(uint64_t v, int option, unsigned shift, int sf) {
    unsigned srcbits = ((option & 3) == 3) ? (sf ? 64u : 32u) : (8u << (option & 3));
    uint64_t val;
    if (srcbits == 64) val = v;
    else if (option >= 4) val = (uint64_t)sign_extend(v, srcbits);
    else val = v & ((1ULL << srcbits) - 1);
    val <<= shift;
    return trunc_sf(val, sf);
}
inline uint64_t extend_v64(uint64_t v, int option, unsigned shift) {
    unsigned bits = ((option & 3) == 3) ? 64u : (8u << (option & 3));
    uint64_t val = (bits == 64) ? v : ((option >= 4) ? (uint64_t)sign_extend(v, bits)
                                                     : (v & ((1ULL << bits) - 1)));
    return val << shift;
}

// Logical operations: 0 and, 1 bic, 2 orr, 3 orn, 4 eor, 5 eon, 6 ands, 7 bics
inline uint64_t logic_op(uint64_t a, uint64_t b, int op, int sf, uint32_t* flags) {
    uint64_t r;
    switch (op) {
        case 0: case 6: r = a & b; break;
        case 1: case 7: r = a & ~b; break;
        case 2: r = a | b; break;
        case 3: r = a | ~b; break;
        case 4: r = a ^ b; break;
        default: r = a ^ ~b; break; // eon
    }
    r = trunc_sf(r, sf);
    if (op >= 6) {
        uint32_t sign = (uint32_t)((r >> (sf ? 63 : 31)) & 1);
        *flags = (sign << 31) | ((r == 0 ? 1u : 0u) << 30);
    }
    return r;
}

inline bool cond_ok(uint32_t f, unsigned cond) {
    if (cond >= 14) return true;
    bool N = (f >> 31) & 1, Z = (f >> 30) & 1, C = (f >> 29) & 1, V = (f >> 28) & 1;
    bool r = false;
    switch (cond >> 1) {
        case 0: r = Z; break;
        case 1: r = C; break;
        case 2: r = N; break;
        case 3: r = V; break;
        case 4: r = C && !Z; break;
        case 5: r = (N == V); break;
        case 6: r = (N == V) && !Z; break;
    }
    return (cond & 1) ? !r : r;
}

inline uint64_t madd_op(uint64_t a, uint64_t b, uint64_t c, int sf) {
    return trunc_sf(a * b + c, sf);
}
inline uint64_t msub_op(uint64_t a, uint64_t b, uint64_t c, int sf) {
    return trunc_sf(c - a * b, sf);
}
inline uint64_t umaddl_op(uint64_t a, uint64_t b, uint64_t c) {
    return (uint64_t)(a & 0xFFFFFFFFULL) * (uint64_t)(b & 0xFFFFFFFFULL) + c;
}
inline uint64_t umsubl_op(uint64_t a, uint64_t b, uint64_t c) {
    return c - (uint64_t)(a & 0xFFFFFFFFULL) * (uint64_t)(b & 0xFFFFFFFFULL);
}
inline uint64_t smaddl_op(uint64_t a, uint64_t b, uint64_t c) {
    return (uint64_t)((int64_t)(int32_t)(uint32_t)a * (int64_t)(int32_t)(uint32_t)b) + c;
}
inline uint64_t smsubl_op(uint64_t a, uint64_t b, uint64_t c) {
    return c - (uint64_t)((int64_t)(int32_t)(uint32_t)a * (int64_t)(int32_t)(uint32_t)b);
}
// Portable 64x64 -> high 64 bits multiply (works with MSVC, GCC and Clang).
inline uint64_t umulh_op(uint64_t a, uint64_t b) {
    uint64_t alo = (uint32_t)a, ahi = a >> 32;
    uint64_t blo = (uint32_t)b, bhi = b >> 32;
    uint64_t p0 = alo * blo;
    uint64_t p1 = alo * bhi;
    uint64_t p2 = ahi * blo;
    uint64_t p3 = ahi * bhi;
    uint64_t mid = (p0 >> 32) + (uint32_t)p1 + (uint32_t)p2;
    return p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
}
inline uint64_t smulh_op(uint64_t a, uint64_t b) {
    uint64_t hi = umulh_op(a, b);
    if ((int64_t)a < 0) hi -= b;
    if ((int64_t)b < 0) hi -= a;
    return hi;
}
inline uint64_t udiv_op(uint64_t a, uint64_t b, int sf) {
    uint64_t m = mask_sf(sf);
    a &= m; b &= m;
    if (b == 0) return 0;
    return a / b;
}
inline uint64_t sdiv_op(uint64_t a, uint64_t b, int sf) {
    if (sf) {
        int64_t x = (int64_t)a, y = (int64_t)b;
        if (y == 0) return 0;
        if (x == INT64_MIN && y == -1) return (uint64_t)x;
        return (uint64_t)(x / y);
    }
    int32_t x = (int32_t)(uint32_t)a, y = (int32_t)(uint32_t)b;
    if (y == 0) return 0;
    if (x == INT32_MIN && y == -1) return (uint64_t)(uint32_t)x;
    return (uint64_t)(uint32_t)(x / y);
}

inline uint64_t rev64_bits(uint64_t v, unsigned bytes) {
    uint64_t r = 0;
    for (unsigned i = 0; i < bytes; ++i) r |= ((v >> (8 * i)) & 0xFFULL) << (8 * (bytes - 1 - i));
    return r;
}
inline uint64_t rbit_op(uint64_t v, int sf) {
    unsigned bits = sf ? 64u : 32u;
    v = trunc_sf(v, sf);
    uint64_t r = 0;
    for (unsigned i = 0; i < bits; ++i) r |= ((v >> i) & 1ULL) << (bits - 1 - i);
    return r;
}
inline uint64_t rev16_op(uint64_t v, int sf) {
    unsigned bits = sf ? 64u : 32u;
    v = trunc_sf(v, sf);
    uint64_t r = 0;
    for (unsigned i = 0; i < bits; i += 16) {
        uint64_t h = (v >> i) & 0xFFFFULL;
        h = ((h & 0xFF) << 8) | ((h >> 8) & 0xFF);
        r |= h << i;
    }
    return r;
}
inline uint64_t rev32_op(uint64_t v, int sf) {
    v = trunc_sf(v, sf);
    uint64_t lo = rev64_bits((uint32_t)v, 4);
    if (!sf) return lo;
    uint64_t hi = rev64_bits((uint32_t)(v >> 32), 4);
    return lo | (hi << 32);
}
inline uint64_t rev_op(uint64_t v, int sf) {
    return rev64_bits(trunc_sf(v, sf), sf ? 8u : 4u);
}
inline uint64_t clz_op(uint64_t v, int sf) {
    if (sf) {
        if (v == 0) return 64;
        uint64_t n = 0;
        for (int i = 63; i >= 0 && ((v >> i) & 1ULL) == 0; --i) ++n;
        return n;
    }
    uint32_t w = (uint32_t)v;
    if (w == 0) return 32;
    uint64_t n = 0;
    for (int i = 31; i >= 0 && ((w >> i) & 1u) == 0; --i) ++n;
    return n;
}
inline uint64_t cls_op(uint64_t v, int sf) {
    v = trunc_sf(v, sf);
    unsigned sign = (unsigned)((v >> (sf ? 63 : 31)) & 1ULL);
    if (sign) v = (~v) & mask_sf(sf);
    return clz_op(v, sf) > 0 ? clz_op(v, sf) - 1 : (sf ? 63u : 31u);
}

inline int highest_bit(uint32_t v) {
    int p = -1;
    while (v) { ++p; v >>= 1; }
    return p;
}
inline void decode_bit_masks(uint32_t n, uint32_t imms, uint32_t immr, int datasize,
                             uint64_t* wmask, uint64_t* tmask) {
    uint32_t upper = (n << 6) | ((~imms) & 0x3F);
    int length = highest_bit(upper);
    if (length < 1) { *wmask = 0; *tmask = 0; return; }
    uint32_t levels = (1u << length) - 1;
    uint32_t S = imms & levels, R = immr & levels;
    uint32_t diff = (S - R) & levels;
    unsigned esize = 1u << length;
    uint64_t welem = (S + 1 >= 64) ? ~0ULL : ((1ULL << (S + 1)) - 1ULL);
    uint64_t telem = (diff + 1 >= 64) ? ~0ULL : ((1ULL << (diff + 1)) - 1ULL);
    uint64_t emask = (esize >= 64) ? ~0ULL : ((1ULL << esize) - 1ULL);
    R %= esize;
    uint64_t wr = (R == 0) ? (welem & emask)
                           : ((((welem & emask) >> R) | ((welem & emask) << (esize - R))) & emask);
    uint64_t w = 0, t = 0;
    for (unsigned off = 0; off < (unsigned)datasize; off += esize) {
        w |= wr << off;
        t |= telem << off;
    }
    uint64_t dm = mask_sf(datasize == 64 ? 1 : 0);
    *wmask = w & dm;
    *tmask = t & dm;
}
// opc: 0 SBFM, 1 BFM, 2 UBFM. packed = (immr << 6) | imms.
inline uint64_t extr_op(uint64_t hi, uint64_t lo, unsigned lsb, int sf) {
    if (sf) {
        lsb &= 63u;
        if (lsb == 0) return lo;
        return (lo >> lsb) | (hi << (64 - lsb));
    }
    uint32_t h = (uint32_t)hi, l = (uint32_t)lo;
    lsb &= 31u;
    if (lsb == 0) return l;
    return (uint64_t)((uint32_t)((l >> lsb) | (h << (32 - lsb))));
}
inline uint64_t bfm_op(uint64_t dst, uint64_t src, unsigned packed, int opc, int sf) {
    unsigned immr = (packed >> 6) & 0x3F, imms = packed & 0x3F;
    int datasize = sf ? 64 : 32;
    uint64_t dm = mask_sf(sf);
    uint64_t wmask = 0, tmask = 0;
    decode_bit_masks((uint32_t)sf, imms, immr, datasize, &wmask, &tmask);
    uint64_t sv = trunc_sf(src, sf);
    unsigned R = immr % (unsigned)datasize;
    uint64_t rorv = R ? (((sv >> R) | (sv << (datasize - R))) & dm) : sv;
    uint64_t bot = (trunc_sf(dst, sf) & (~wmask & dm)) | (rorv & wmask);
    uint64_t res;
    if (opc == 1) res = bot;
    else if (opc == 2) res = bot & tmask;
    else {
        unsigned S = imms % (unsigned)datasize;
        uint32_t top = (uint32_t)((sv >> S) & 1);
        res = top ? (bot | (~tmask & dm)) : (bot & tmask);
    }
    return trunc_sf(res, sf);
}

inline uint64_t csel_op(Context* c, int op2, uint64_t a, uint64_t b, unsigned cond, int sf) {
    bool ok = cond_ok(c->flags, cond);
    uint64_t r;
    if (ok) r = a;
    else if (op2 == 0) r = b;
    else if (op2 == 1) r = b + 1;
    else if (op2 == 2) r = ~b;
    else r = (uint64_t)(-(int64_t)b);
    return trunc_sf(r, sf);
}
inline void ccmp_op(Context* c, uint64_t a, uint64_t b, unsigned cond, unsigned nzcv,
                    int sf, bool sub, bool use_imm) {
    if (cond_ok(c->flags, cond)) {
        uint32_t nf = 0;
        if (sub) sub_op(a, use_imm ? b : b, sf, &nf, true);
        else add_op(a, b, sf, &nf, true);
        c->flags = nf;
    } else {
        c->flags = (nzcv & 0xFu) << 28;
    }
}

} // namespace a64
