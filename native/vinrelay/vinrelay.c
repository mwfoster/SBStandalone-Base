#include "mongoose.h"
#include <ctype.h>
#include <inttypes.h>
#define CHUNK 65536
#define LIMIT (2ULL * 1024 * 1024 * 1024)
static struct mg_connection *radio;
static char key[33];
static uint64_t pos, total, last_data;
static const char cors[]="Access-Control-Allow-Origin: *\r\nCache-Control: no-store\r\n";
static bool equals(struct mg_str s,const char *v){return !mg_strcmp(s,mg_str(v));}
static bool number(const char *s,uint64_t *n){
  if(!*s)return false;
  *n=0;
  while(*s){if(*s<'0'||*s>'9')return false;*n=*n*10+(*s++-'0');if(*n>LIMIT)return false;}
  return true;
}
static void handle(struct mg_connection *c,int ev,void *data){
  if(ev==MG_EV_CLOSE && c==radio){radio=NULL;key[0]=0;}
  if(ev==MG_EV_POLL && c==radio && mg_millis()-last_data>90000)c->is_closing=1;
  if(ev!=MG_EV_HTTP_MSG)return;
  struct mg_http_message *m=data;
  char path[104], *arg;
  if(m->uri.len>=sizeof(path))goto bad;
  memcpy(path,m->uri.buf,m->uri.len);path[m->uri.len]=0;
  if(strlen(path)!=m->uri.len||strlen(path)<36||path[2]!='/')goto bad;
  char *token=path+3;
  for(int i=0;i<32;i++)if(!isxdigit((unsigned char)token[i]))goto bad;
  if(token[32]!='/')goto bad;
  token[32]=0;arg=token+33;
  if(path[1]=='r' && equals(m->method,"GET")){
    // Only a player on this Radio can authorize a sender's random token.
    struct sockaddr_in local={0},peer={0};socklen_t len=sizeof(local); int fd=(int)(intptr_t)c->fd;
    if(getsockname(fd,(struct sockaddr*)&local,&len)||getpeername(fd,(struct sockaddr*)&peer,&len))goto bad;
    if(peer.sin_addr.s_addr!=local.sin_addr.s_addr && (ntohl(peer.sin_addr.s_addr)>>24)!=127)goto bad;
    char *ext=strstr(arg,".mp3");uint64_t length,offset=0;
    if(!ext||strcmp(ext,".mp3"))goto bad;
    *ext=0;
    if(!number(arg,&length)||!length)goto bad;
    struct mg_str *range=mg_http_get_header(m,"Range");
    if(range){
      char buf[48];if(range->len<8||range->len>=sizeof(buf))goto bad;
      memcpy(buf,range->buf,range->len);buf[range->len]=0;
      if(strncmp(buf,"bytes=",6)||buf[range->len-1]!='-')goto bad;
      buf[range->len-1]=0;if(!number(buf+6,&offset)||offset>=length)goto bad;
    }
    if(radio)radio->is_closing=1;
    radio=c;memcpy(key,token,33);total=length;pos=offset;last_data=mg_millis();
    mg_printf(c,"HTTP/1.1 %s\r\nContent-Type: audio/mpeg\r\nAccept-Ranges: bytes\r\nConnection: close\r\n",range?"206 Partial Content":"200 OK");
    if(range)mg_printf(c,"Content-Range: bytes %lu-%lu/%lu\r\n",(unsigned long)pos,(unsigned long)(total-1),(unsigned long)total);
    mg_printf(c,"Content-Length: %lu\r\n\r\n",(unsigned long)(total-pos));
    return;
  }
  if(!radio||strcmp(token,key)){mg_http_reply(c,404,cors,"waiting");return;}
  if(path[1]=='q' && equals(m->method,"GET")){
    mg_http_reply(c,200,cors,"%lu",(unsigned long)pos);return;
  }
  uint64_t offset;
  if(path[1]!='w'||!equals(m->method,"POST")||!number(arg,&offset))goto bad;
  if(offset!=pos||radio->send.len>2*CHUNK){mg_http_reply(c,409,cors,"%lu",(unsigned long)pos);return;}
  if(!m->body.len||m->body.len>CHUNK||m->body.len>total-pos)goto bad;
  if(!mg_send(radio,m->body.buf,m->body.len)){radio->is_closing=1;goto bad;}
  pos+=m->body.len;last_data=mg_millis();
  mg_http_reply(c,200,cors,"%lu",(unsigned long)pos);
  if(pos==total)radio->is_draining=1;
  return;
bad:mg_http_reply(c,400,cors,"invalid");
}
int main(void){
 struct mg_mgr mgr;mg_log_set(MG_LL_NONE);mg_mgr_init(&mgr);
 if(!mg_http_listen(&mgr,"http://0.0.0.0:18924",handle,NULL))return 1;
 for(;;)mg_mgr_poll(&mgr,100);
}
