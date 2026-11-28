#include <stdio.h>

extern char *gets(char *);

/* 让二进制里存在一份 "/bin/sh"，后面 execve 的参数指向它 */
char binsh[] = "/bin/sh";

int main(void)
{
    char s[100];

    setvbuf(stdout, 0, _IONBF, 0);
    puts("no system, no shellcode. build execve by ROP");
    gets(s);                  /* 漏洞点 */
    puts("bye");
    return 0;
}