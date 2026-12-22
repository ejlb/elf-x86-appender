#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <error.h>
#include <elf.h>

// the appender signature matches the entry point patching code
// (find_patch_point) in the plaintext body - it only shows up in
// files carrying an unencrypted copy of the virus
#define SIG_APPENDER_LEN 15
unsigned char sig_appender[SIG_APPENDER_LEN] = {
    0x81, 0x3b, 0x31, 0xff, 0x31, 
    0xf6, 0x75, 0x0b, 0x81, 0x7b,
    0x04, 0xb0, 0x01, 0x31, 0xdb
};

int sig_match(unsigned char *buffer, unsigned char *sig, int len) {
    int i = 0;
    for(i = 0; i < len; i++) {
        if(buffer[i] != sig[i]) {
            return 0;
        }
    }
    return 1;
}

// slide a window over the whole file looking for one signature
int sig_scan(int fd, unsigned char *sig, int len) {
    unsigned char buffer[len];

    lseek(fd, 0, SEEK_SET);
    while(read(fd, buffer, len) > 0) {
        if(sig_match(buffer, sig, len)) {
            return 1;
        }
        // advance by one byte
        if(read(fd, buffer, 1) == 0)
            break;
        lseek(fd, -(len), SEEK_CUR);
    }
    return 0;
}

// the polymorphic stub leaves no fixed bytes behind, so the stealth
// check is structural instead: the appender plants the stub in the
// text segment padding and points e_entry at it, and it patches the
// program headers (filesz/memsz) but never the section headers -
// on an infected host e_entry falls inside no section at all.
// a clean host's entry is crt1's _start, inside .text
int entry_in_padding(int fd) {
    Elf32_Ehdr ehdr;
    Elf32_Shdr shdr;
    unsigned char buf[sizeof(Elf32_Ehdr)];
    off_t off;
    int i;

    lseek(fd, 0, SEEK_SET);
    if(read(fd, buf, sizeof(buf)) != sizeof(buf))
        return 0;
    memcpy(&ehdr, buf, sizeof(ehdr));

    // only the targets the virus can infect: 32-bit i386 executables
    if(memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0)
        return 0;
    if(ehdr.e_ident[EI_CLASS] != ELFCLASS32)
        return 0;
    if(ehdr.e_type != ET_EXEC)
        return 0;
    if(ehdr.e_machine != EM_386)
        return 0;
    // no section table: nothing to check against
    if(ehdr.e_shoff == 0 || ehdr.e_shnum == 0)
        return 0;

    for(i = 0; i < ehdr.e_shnum; i++) {
        off = ehdr.e_shoff + (off_t) i * ehdr.e_shentsize;
        if(pread(fd, &shdr, sizeof(shdr), off) != sizeof(shdr))
            return 0;

        // only allocated progbits sections hold file content the
        // entry could legally live in (skips NOBITS, debug sections
        // with sh_addr == 0, etc.)
        if(shdr.sh_type != SHT_PROGBITS)
            continue;
        if((shdr.sh_flags & SHF_ALLOC) == 0)
            continue;
        if(shdr.sh_size == 0)
            continue;

        if(ehdr.e_entry >= shdr.sh_addr &&
           ehdr.e_entry < shdr.sh_addr + shdr.sh_size)
            return 0;    // entry inside a section: clean
    }

    return 1;            // entry inside no section: the padding
}

int main(int argc, char *argv[]) {
    if(argc != 2) {
        printf("%s <file>\n", argv[0]);
        exit(-1);
    }

    int fd;

    if((fd = open(argv[1], O_RDONLY)) == -1) {
        perror("open()");
        exit(-1);
    }

    // the appender carries both the stub and the plaintext body,
    // so its signature is checked first
    if(sig_scan(fd, sig_appender, SIG_APPENDER_LEN)) {
        printf("%s is infected (appender)\n", argv[1]);
        return 1;
    }

    if(entry_in_padding(fd)) {
        printf("%s is infected (stealth)\n", argv[1]);
        return 1;
    }

    printf("%s is clean\n", argv[1]);
    close(fd);
    return 0;
}