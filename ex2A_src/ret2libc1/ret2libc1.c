#include <stdio.h>
#include <stdlib.h>

extern char *gets(char *);

/* .data 段里存在一份 "/bin/sh"，供后面 system 的参数使用 */
char cmd[] = "/bin/sh";

/* 只为把 system@plt 引入二进制。
   注意参数是 NULL —— 就算有人直接跳到这个函数，也拿不到 shell */
void not_reachable(void)
{
    system(NULL);
}

int main(void)
{
    char s[100];

    setvbuf(stdout, 0, _IONBF, 0);
    puts("RET2LIBC >_<");
    gets(s);                  /* 漏洞点 */
    puts("bye");
    return 0;
}