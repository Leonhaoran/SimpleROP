#include <stdio.h>
#include <stdlib.h>
#include <time.h>

extern char *gets(char *);

/* 后门：猜对随机数才给 shell —— 和课件里 secure() 的行为一致 */
void secure(void)
{
    int r, guess;

    srand(time(0));
    r = rand();
    scanf("%d", &guess);
    if (guess == r)
        system("/bin/sh");
}

int main(void)
{
    char s[100];

    setvbuf(stdout, 0, _IONBF, 0);          /* 关掉输出缓冲，方便交互 */
    puts("There is something amazing here, do you know anything?");
    gets(s);                                 /* 漏洞点：不检查长度 */
    puts("Maybe I will tell you next time !");
    return 0;
}