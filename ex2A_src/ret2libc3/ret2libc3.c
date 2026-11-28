#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern char *gets(char *);

/* 只为把 write@plt 引进二进制；正常执行流永远到不了这里 */
void not_reachable(void)
{
    write(1, "x", 1);
}

int main(void)
{
    char s[100];

    setvbuf(stdout, 0, _IONBF, 0);
    puts("ret2libc3: leak it yourself");
    gets(s);                      /* 漏洞点 */
    puts("bye");
    return 0;
}