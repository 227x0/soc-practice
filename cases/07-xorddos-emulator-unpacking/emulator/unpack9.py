from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import (UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EAX,
    UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_ESI,
    UC_X86_REG_EDI, UC_X86_REG_EBP)
import struct, os

data = open('vynhnctmmd','rb').read()
e_phoff = struct.unpack_from('<I', data, 0x1C)[0]
e_phnum = struct.unpack_from('<H', data, 0x2C)[0]
entry   = struct.unpack_from('<I', data, 0x18)[0]

mu = Uc(UC_ARCH_X86, UC_MODE_32)
for i in range(e_phnum):
    off = e_phoff + i*0x20
    p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from('<8I', data, off)
    if p_type != 1: continue
    base = p_vaddr & ~0xFFF
    end  = (p_vaddr + p_memsz + 0xFFF) & ~0xFFF
    mu.mem_map(base, end - base)
    mu.mem_write(p_vaddr, data[p_offset:p_offset+p_filesz])

STACK = 0xB0000000
mu.mem_map(STACK, 0x100000)
TOP = STACK + 0x80000
def p32(v): return struct.pack('<I', v)
cursor = TOP - 0x100
mu.mem_write(cursor, b'/tmp/x\x00'); arg0 = cursor
cursor -= 0x100
auxv = [(3, 0x10000+e_phoff),(4,0x20),(5,e_phnum),(6,0x1000),(9,entry),(0,0)]
items = [1, arg0, 0, 0]
for k,v in auxv: items += [k,v]
blob = b''.join(p32(x) for x in items)
esp = cursor - len(blob)
mu.mem_write(esp, blob)
mu.reg_write(UC_X86_REG_ESP, esp)

log = open('trace.log', 'w')
os.makedirs('blocks', exist_ok=True)

bump = [0x20000000]
memfd_data = bytearray()
memfd_writes = [0]
written_pages = set()   # страницы, записанные ПОСЛЕ старта (кандидаты в свежий код)
exec_maps = []          # (base, len) mmap с PROT_EXEC
STUB_LO, STUB_HI = 0x646000, 0x8e7000

def note(s):
    log.write(s + '\n'); log.flush()

def map_at(addr, length, tag):
    length = (length + 0xFFF) & ~0xFFF
    base = addr & ~0xFFF
    try: mu.mem_map(base, ((addr+length+0xFFF)&~0xFFF) - base)
    except Exception: pass
    return addr
def map_new(length):
    length = (length + 0xFFF) & ~0xFFF
    base = bump[0]; mu.mem_map(base, length); bump[0] += length
    return base

n = [0]
transitions = []
DONE = [False]

def hook_code(uc, addr, size, user):
    n[0] += 1
    # реальный переход: EIP вне стаба, в странице, записанной после старта
    if not DONE[0] and n[0] > 5000 and not (STUB_LO <= addr < STUB_HI):
        pg = addr & ~0xFFF
        if pg in written_pages:
            transitions.append((n[0], addr))
            note('TRANSITION #%d at instr %d -> EIP=%x' % (len(transitions), n[0], addr))
            # дампим состояние на каждом переходе
            for (b0, e0, perm) in uc.mem_regions():
                try:
                    blob_r = bytes(uc.mem_read(b0, e0 - b0 + 1))
                    open('blocks/t%d_%08x_%08x.bin' % (len(transitions), b0, e0), 'wb').write(blob_r)
                except Exception: pass
            if len(transitions) >= 3:
                DONE[0] = True
                uc.emu_stop()
            return
    if uc.mem_read(addr, 2) == b'\xcd\x80':
        eax = uc.reg_read(UC_X86_REG_EAX)
        ebx = uc.reg_read(UC_X86_REG_EBX)
        ecx = uc.reg_read(UC_X86_REG_ECX)
        edx = uc.reg_read(UC_X86_REG_EDX)
        esi = uc.reg_read(UC_X86_REG_ESI)
        edi = uc.reg_read(UC_X86_REG_EDI)
        ebp = uc.reg_read(UC_X86_REG_EBP)
        ret = 0
        if eax == 356:
            ret = 100
            note('memfd_create(name=%x flags=%x) -> fd 100' % (ebx, ecx))
        elif eax == 4:
            if ebx == 100:
                chunk = bytes(uc.mem_read(ecx, edx))
                memfd_data.extend(chunk)
                memfd_writes[0] += 1
                open('blocks/memfd_w%03d.bin' % memfd_writes[0], 'wb').write(chunk)
                note('memfd write #%d: buf=%x len=%x (total %x)' % (memfd_writes[0], ecx, edx, len(memfd_data)))
            else:
                note('write(fd=%d len=%x)' % (ebx, edx))
            ret = edx
        elif eax in (90, 192):
            if eax == 90:
                a_addr, a_len, a_prot, a_flags, a_fd, a_off = struct.unpack('<6I', bytes(uc.mem_read(ebx, 24)))
            else:
                a_addr, a_len, a_prot, a_flags, a_fd, a_off = ebx, ecx, edx, esi, edi, ebp * 0x1000
            note('mmap%s(addr=%x len=%x prot=%x flags=%x fd=%d off=%x)' % ('2' if eax==192 else '', a_addr, a_len, a_prot, a_flags, a_fd, a_off))
            if a_fd == 100 and len(memfd_data):
                tgt = a_addr if a_addr else map_new(a_len)
                map_at(tgt, a_len, 'memfd')
                src = bytes(memfd_data[a_off:a_off+a_len]).ljust(a_len, b'\x00')
                uc.mem_write(tgt, src)
                for pg in range(tgt & ~0xFFF, (tgt+a_len+0xFFF)&~0xFFF, 0x1000):
                    written_pages.add(pg)
                note('  -> memfd mapped at %x (%x bytes copied)' % (tgt, a_len))
                if a_prot & 4: exec_maps.append((tgt, a_len))
                ret = tgt
            else:
                ret = a_addr if a_addr else map_new(a_len)
                if a_addr: map_at(a_addr, a_len, 'anon')
                if a_prot & 4:
                    exec_maps.append((ret, a_len))
                    for pg in range(ret & ~0xFFF, (ret+a_len+0xFFF)&~0xFFF, 0x1000):
                        written_pages.add(pg)
        elif eax == 125:
            note('mprotect(addr=%x len=%x prot=%x)' % (ebx, ecx, edx))
            if edx & 4:
                for pg in range(ebx & ~0xFFF, (ebx+ecx+0xFFF)&~0xFFF, 0x1000):
                    written_pages.add(pg)
            ret = 0
        elif eax == 45:
            ret = bump[0]
        elif eax == 1 or eax == 252:
            note('exit(%d)' % ebx)
            uc.emu_stop(); return
        else:
            note('syscall %d (ebx=%x ecx=%x edx=%x)' % (eax, ebx, ecx, edx))
            ret = 0
        uc.reg_write(UC_X86_REG_EAX, ret & 0xFFFFFFFF)
        uc.reg_write(UC_X86_REG_EIP, addr + 2)

mu.hook_add(UC_HOOK_CODE, hook_code)
try:
    mu.emu_start(entry, 0, count=600_000_000)
except Exception as e:
    note('EXC: %s EIP=%x' % (e, mu.reg_read(UC_X86_REG_EIP)))

note('END instr=%d transitions=%s' % (n[0], [(i, hex(a)) for i, a in transitions]))
open('blocks/memfd_full.bin','wb').write(bytes(memfd_data))
print('done. instr=%d transitions=%s memfd=%x bytes' % (n[0], [(i,hex(a)) for i,a in transitions], len(memfd_data)))
