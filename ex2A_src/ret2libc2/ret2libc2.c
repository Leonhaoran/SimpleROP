#include <stdio.h>
#include <stdlib.h>

extern char *gets(char *);

/* 可写的全局缓冲区，用来存运行时写入的 "/bin/sh" */
char buf2[100];

/* 只为把 system@plt 引进二进制；参数是 NULL，跳进去也没用 */
void not_reachable(void)
{
    system(NULL);
}

int main(void)
{
    char s[100];

    setvbuf(stdout, 0, _IONBF, 0);
    puts("ret2libc2: where is ?");
    gets(s);                  /* 漏洞点 */
    puts("bye");
    return 0;
}