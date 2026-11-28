#include <stdio.h>
#include <stdlib.h>

extern char *gets(char *);

int main(void)
{
    char s[100];

    setvbuf(stdout, 0, _IONBF, 0);
    puts("ret2dlresolve: no leak, no system");
    gets(s);                       /* 漏洞点 */
    puts("bye");
    return 0;
}