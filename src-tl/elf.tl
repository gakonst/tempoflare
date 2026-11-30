// Static ELF64 writer in tl0 (link after rt.tl): the exact bytes of
// stage0's Gen::elf (src/tl0/mod.rs). Names are prefixed elf_.
//
// API. tl0 passes only u64 values, so the inputs are globals this file owns:
// the caller fills elf_code[0..elf_code_len] with machine code,
// elf_data[0..elf_data_len] with the initialized bytes of the RW segment,
// sets elf_data_size to the RW segment's memory size, then calls
// elf_write(), which emits the whole file through rt.tl's put(); the
// caller flushes. A tl0 compiler emits straight into elf_code/elf_data.
//
// Layout: ELF header (64 bytes), two PT_LOAD headers (56 bytes each), so
// code starts at file offset 176 and the entry point is 0x400000 + 176.
//   PT_LOAD R+X: offset 0, vaddr 0x400000, filesz = memsz = 176 + code len.
//   PT_LOAD RW:  offset data_off = (176 + code len) rounded up to 4096,
//                vaddr 0x10000000, filesz = data len,
//                memsz = max(elf_data_size, data len) rounded up to 8.
// Then the code, zeros up to data_off, the data.

const ELF_HDR = 176;
const ELF_TEXT_BASE = 0x400000;
const ELF_DATA_BASE = 0x10000000;
const ELF_PAGE = 4096;
const ELF_CODE_CAP = 16777216;
const ELF_DATA_CAP = 4194304;

var elf_code: [u8; ELF_CODE_CAP];
var elf_code_len: u64;
var elf_data: [u8; ELF_DATA_CAP];
var elf_data_len: u64;
var elf_data_size: u64;

@total fn elf_u8(v: u64) -> u64 {
    put(v & 255);
    return 0;
}

@total fn elf_u16(v: u64) -> u64 {
    elf_u8(v);
    elf_u8(v >> 8);
    return 0;
}

@total fn elf_u32(v: u64) -> u64 {
    elf_u16(v & 0xffff);
    elf_u16(v >> 16);
    return 0;
}

@total fn elf_u64(v: u64) -> u64 {
    elf_u32(v & 0xffffffff);
    elf_u32(v >> 32);
    return 0;
}

// n zero bytes.
@total fn elf_zeros(n: u64) -> u64 {
    let i = 0;
    if n > ELF_PAGE {
        rt_fatal(1);
    }
    while i < n fuel ELF_PAGE {
        put(0);
        i = i + 1;
    }
    return 0;
}

// x rounded up to a multiple of m.
fn elf_round(x: u64, m: u64) -> u64 {
    if x > 281474976710656 || m == 0 || m > 1048576 {
        rt_fatal(1);
    }
    return (x + m - 1) / m * m;
}

@total fn elf_phdr(flags: u64, off: u64, vaddr: u64, filesz: u64, memsz: u64) -> u64 {
    elf_u32(1);
    elf_u32(flags);
    elf_u64(off);
    elf_u64(vaddr);
    elf_u64(vaddr);
    elf_u64(filesz);
    elf_u64(memsz);
    elf_u64(ELF_PAGE);
    return 0;
}

fn elf_write() -> u64 {
    if elf_code_len > ELF_CODE_CAP {
        rt_fatal(90);
    }
    if elf_data_len > ELF_DATA_CAP {
        rt_fatal(91);
    }
    let code_end = ELF_HDR + elf_code_len;
    let data_off = elf_round(code_end, ELF_PAGE);
    if data_off < code_end {
        rt_fatal(1);
    }
    let dl = elf_data_len;
    if dl > ELF_DATA_CAP {
        rt_fatal(91);
    }
    // e_ident: magic, ELFCLASS64, little-endian, version 1, SysV ABI, padding.
    elf_u8(0x7f);
    elf_u8('E');
    elf_u8('L');
    elf_u8('F');
    elf_u8(2);
    elf_u8(1);
    elf_u8(1);
    elf_u8(0);
    elf_u64(0);
    elf_u16(2);
    elf_u16(62);
    elf_u32(1);
    elf_u64(ELF_TEXT_BASE + ELF_HDR);
    elf_u64(64);
    elf_u64(0);
    elf_u32(0);
    elf_u16(64);
    elf_u16(56);
    elf_u16(2);
    elf_zeros(6);
    elf_phdr(5, 0, ELF_TEXT_BASE, code_end, code_end);
    let memsz = elf_data_size;
    if memsz < elf_data_len {
        memsz = elf_data_len;
    }
    elf_phdr(6, data_off, ELF_DATA_BASE, elf_data_len, elf_round(memsz, 8));
    let i = 0;
    while i < elf_code_len fuel ELF_CODE_CAP {
        put(elf_code[i]);
        i = i + 1;
    }
    elf_zeros(data_off - code_end);
    i = 0;
    while i < dl fuel ELF_DATA_CAP {
        put(elf_data[i]);
        i = i + 1;
    }
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
