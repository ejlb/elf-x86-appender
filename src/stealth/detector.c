#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <error.h>

// two signatures, one per virus variant
//
// the appender signature matches the entry point patching code
// (find_patch_point) in the plaintext body - it only shows up in
// files carrying an unencrypted copy of the virus
#define SIG_APPENDER_LEN 15
unsigned char sig_appender[SIG_APPENDER_LEN] = {
    0x81, 0x3b, 0x31, 0xff, 0x31, 
    0xf6, 0x75, 0x0b, 0x81, 0x7b,
    0x04, 0xb0, 0x01, 0x31, 0xdb
};

// the stealth signature matches the decrypt stub planted in the
// padding of a stealth-infected host: the mmap2 setup for the
// anonymous RWX copy-decrypt buffer
//   mov $7,  %edx      PROT_READ|WRITE|EXEC
//   mov $34, %esi      MAP_PRIVATE|MAP_ANONYMOUS
//   mov $-1, %ebp      fd
//   xor %edi, %edi     offset
//   int $0x80          mmap2
// these instructions are fixed across builds; only the length
// immediates between them vary and none fall inside this window
#define SIG_STEALTH_LEN 26
unsigned char sig_stealth[SIG_STEALTH_LEN] = {
    0xba, 0x07, 0x00, 0x00, 0x00,
    0xbe, 0x22, 0x00, 0x00, 0x00,
    0xbd, 0xff, 0xff, 0xff, 0xff,
    0x31, 0xff,
    0xcd, 0x80,
    0x89, 0xc7,
    0x59,
    0x83, 0xe9, 0x05,
    0xbb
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
    // so its signature wins outright: a file with an unencrypted
    // copy of the virus is an appender infection even if an older
    // stealth copy sits earlier in the file
    if(sig_scan(fd, sig_appender, SIG_APPENDER_LEN)) {
        printf("%s is infected (appender)\n", argv[1]);
        return 1;
    }

    if(sig_scan(fd, sig_stealth, SIG_STEALTH_LEN)) {
        printf("%s is infected (stealth)\n", argv[1]);
        return 1;
    }

    printf("%s is clean\n", argv[1]);
    close(fd);
    return 0;
}