#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <math.h>
#include <inttypes.h>
#include <ctype.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "multiaddr/base58.h"
#include "multiaddr/varhexutils.h"
#include "multiaddr/varint.h"
#include "multiaddr/protocols.h"
#include "multiaddr/protoutils.h"

extern char *strtok_r(char *, const char *, char **);

/* Append a multiaddr protocol code to the hex `processed` buffer as a proper
 * varint (the multiaddr spec encodes the code as an unsigned varint). This
 * replaces the old Int_To_Hex emit, which wrote big-endian hex bytes and only
 * coincided with varint for codes < 128 — so codes >= 128 (p2p=421, udp=273,
 * p2p-circuit=290, tls=448, ...) produced non-compliant binary. For codes < 128
 * the varint is a single byte, identical to the previous output. */
static void append_code_varint_hex(char* processed, uint64_t code) {
	char tmp[3];
	do {
		uint8_t b = (uint8_t)(code & 0x7f);
		code >>= 7;
		if (code)
			b |= 0x80;
		sprintf(tmp, "%02x", b);
		strcat(processed, tmp);
	} while (code);
}


//////////////////////////////////////////////////////////
char ASCII2bits(char ch) {
   if (ch >= '0' && ch <= '9') {
      return (ch - '0');
   } else if (ch >= 'a' && ch <= 'z') {
      return (ch - 'a') + 10;
   } else if (ch >= 'A' && ch <= 'Z') {
      return (ch - 'A') + 10;
   }
   return 0; // fail
}

void hex2bin (char *dst, char *src, int len)
{
    while (len--) {
        *dst    = ASCII2bits(*src++) << 4; // higher bits
        *dst++ |= ASCII2bits(*src++);      // lower  bits
    }
}

char bits2ASCII(char b) {
   if (b >= 0 && b < 10) {
      return (b + '0');
   } else if (b >= 10 && b <= 15) {
      return (b - 10 + 'a');
   }
   return 0; // fail
}

void bin2hex (char *dst, char *src, int len)
{
    while (len--) {
        *dst++ = bits2ASCII((*src >> 4) & 0xf);    // higher bits
        *dst++ = bits2ASCII(*src++ & 0xf); // lower  bits
    }
    *dst = '\0';
}
//////////////////////////////////////////////////////////
//IPv4 VALIDATOR
#define DELIM "."

/* return 1 if string contain only digits, else return 0 */
int valid_digit(char *ip_str)
{
	int err = 0;
    while (*ip_str) {
        if (*ip_str >= '0' && *ip_str <= '9')
            ++ip_str;
        else
            return 0;
    }
    return 1;
}

/* return 1 if IP string is valid, else return 0 */
int is_valid_ipv4(char *ip_str)
{
    int i, num, dots = 0;
    char *ptr;
	int err=0;
    if (ip_str == NULL)
        err = 1;

    // See following link for strtok()
    // http://pubs.opengroup.org/onlinepubs/009695399/functions/strtok_r.html
    char* saveptr = NULL;
    ptr = strtok_r(ip_str, DELIM, &saveptr);

    if (ptr == NULL)
        err = 1;

    while (ptr)
	{

        /* after parsing string, it must contain only digits */
        if (!valid_digit(ptr))
            err = 1;

        num = atoi(ptr);

        /* check for valid IP */
        if (num >= 0 && num <= 255) {
            /* parse remaining string */
            ptr = strtok_r(NULL, DELIM, &saveptr);
            if (ptr != NULL)
                ++dots;
        } else
            err = 1;
    }

    /* valid IP string must contain 3 dots */
    if (dots != 3)
	{
        err = 1;
	}
	if(err == 0)
	{
    return 1;
	}
	else
	{
		return 0;
	}
}


//////////////IPv6 Validator
#define MAX_HEX_NUMBER_COUNT 8

int ishexdigit(char ch)
{
   if((ch>='0'&&ch<='9')||(ch>='a'&&ch<='f')||(ch>='A'&&ch<='F'))
      return(1);
   return(0);
}

int is_valid_ipv6(char *str)
{
   int hdcount=0;
   int hncount=0;
   int err=0;
   int packed=0;

   if(*str==':')
   {
      str++;
      if(*str!=':')
         return(0);
      else
      {
         packed=1;
         hncount=1;
         str++;

         if(*str==0)
            return(1);
      }
   }

   if(ishexdigit(*str)==0)
   {
      return(0);
   }

   hdcount=1;
   hncount=1;
   str++;

   while(err==0&&*str!=0)
   {
      if(*str==':')
      {
         str++;
         if(*str==':')
         {
           if(packed==1)
              err=1;
           else
           {
              str++;

          if(ishexdigit(*str) || (*str==0 && hncount < MAX_HEX_NUMBER_COUNT ))
          {
             packed=1;
             hncount++;

             if(ishexdigit(*str))
             {
                if(hncount==MAX_HEX_NUMBER_COUNT)
                {
                   err=1;
                } else
                {
                   hdcount=1;
                   hncount++;
                   str++;
                }
             }
          } else
          {
             err=1;
          }
       }
    }
	else
    {
           if(!ishexdigit(*str))
           {
              err=1;
           } else
           {
              if(hncount==MAX_HEX_NUMBER_COUNT)
              {
                 err=1;
              } else
              {
                  hdcount=1;
                  hncount++;
                  str++;
              }
           }
        }
     }
	 else
     {
        if(ishexdigit(*str))
        {
           if(hdcount==4)
              err=1;
           else
           {
              hdcount++;
              str++;
           }
         } else
            err=1;
     }
   }

   if(hncount<MAX_HEX_NUMBER_COUNT&&packed==0)
      err=1;

    return(err==0);
}
uint64_t ip2int(const char * ipconvertint)
{
	uint64_t final_result =0;
	char * iproc;
	int ipat1=0;
	int ipat2=0;
	int ipat3=0;
	int ipat4=0;
	char ip[16];
	if (ipconvertint == NULL || strlen(ipconvertint) >= sizeof(ip))
		return 0;
	strcpy(ip, ipconvertint);
	/* strtok is NOT thread-safe: its save pointer is process-global, and
	 * concurrent embedded inits interleave parses -> atoi(garbage) ->
	 * segfault (the embedded-start crash). strtok_r keeps state local. */
	char* saveptr = NULL;
	iproc = strtok_r(ip, ".", &saveptr);
	for(int i=0; i<4;i++)
	{
		switch(i)
		{
			case 0:
			{
				ipat1 = atoi(iproc);
				break;
			}
			case 1:
			{
				ipat2 = atoi(iproc);
				break;
			}
			case 2:
			{
				ipat3 = atoi(iproc);
				break;
			}
			case 3:
			{
				ipat4 = atoi(iproc);
				break;
			}
			default:
			{
				fprintf(stderr, "Somebody misplaced an int\n");
				break;
			}
		}
		iproc = strtok_r(NULL, ".", &saveptr);
	}
	final_result =  ((ipat1*pow(2,24))+(ipat2*pow(2,16))+(ipat3*pow(2,8))+ipat4*1);
	return final_result;
}
char * int2ip(int inputintip)
{
	uint32_t ipint = inputintip;
	static __thread char xxx_int2ip_result[16] = "\0";
	bzero(xxx_int2ip_result,16);
	uint32_t ipint0 = (ipint >> 8*3) % 256;
	uint32_t ipint1 = (ipint >> 8*2) % 256;
	uint32_t ipint2 = (ipint >> 8*1) % 256;
	uint32_t ipint3 = (ipint >> 8*0) % 256;
	sprintf(xxx_int2ip_result, "%d.%d.%d.%d", ipint0,ipint1,ipint2,ipint3);
	return xxx_int2ip_result;
}

/**
 * Unserialize the bytes into a string
 * @param results where to put the resultant string
 * @param in_bytes the bytes to unserialize
 * @param in_bytes_size the length of the bytes array
 * @returns 0 on error, otherwise 1
 */
int bytes_to_string(char** buffer, const uint8_t* in_bytes, int in_bytes_size)
{
	uint8_t * bytes = NULL;
	char *results = NULL;
	int size = in_bytes_size;
	struct ProtocolListItem* head = NULL;
	char hex[(in_bytes_size*2)+1];
	//Positioning for memory jump:
	int lastpos = 0;

	// set up variables
	load_protocols(&head);
	memset(hex, 0, (in_bytes_size * 2) + 1);
	char* tmp = (char*)Var_To_Hex((char*)in_bytes, size);
	memcpy(hex, tmp, in_bytes_size * 2);
	free(tmp);
	(void)bytes;

	// allocate memory for results
	*buffer = malloc(800);
	results = *buffer;
	memset(results, 0, 800);


	//Process Hex String
	NAX:
	{
		/* Stage 1: varint-decode the protocol code from the hex string
		 * (2 hex chars per byte). Codes >= 128 span multiple bytes. */
		uint64_t code = 0;
		int code_shift = 0;
		int code_hexlen = 0;
		while (hex[lastpos + code_hexlen] != '\0' && code_hexlen < 20) {
			char b2[3];
			b2[0] = hex[lastpos + code_hexlen];
			b2[1] = hex[lastpos + code_hexlen + 1];
			b2[2] = '\0';
			int byte = Hex_To_Int(b2);
			code |= (uint64_t)(byte & 0x7f) << code_shift;
			code_hexlen += 2;
			code_shift += 7;
			if (!(byte & 0x80))
				break;
		}
		int protocol_int = (int)code;
		struct Protocol* protocol = proto_with_deccode(head, protocol_int);
		if (protocol == NULL) {
			/* Unknown code: stop rendering (best effort). */
			strcat(results, "/");
			unload_protocols(head);
			return 1;
		}
		lastpos += code_hexlen;

		char name[30];
		bzero(name, 30);
		strcpy(name, protocol->name);

		if (protocol->size == 0) {
			/* Marker protocol: no address component. */
			strcat(results, "/");
			strcat(results, name);
			if (lastpos < size * 2)
				goto NAX;
		} else if (protocol->size == -1) {
			/* Variable length: varint(byte_len) || bytes. */
			uint64_t alen = 0;
			int ashift = 0;
			int alen_hexlen = 0;
			while (hex[lastpos + alen_hexlen] != '\0' && alen_hexlen < 20) {
				char b2[3];
				b2[0] = hex[lastpos + alen_hexlen];
				b2[1] = hex[lastpos + alen_hexlen + 1];
				b2[2] = '\0';
				int byte = Hex_To_Int(b2);
				alen |= (uint64_t)(byte & 0x7f) << ashift;
				alen_hexlen += 2;
				ashift += 7;
				if (!(byte & 0x80))
					break;
			}
			lastpos += alen_hexlen;
			size_t bodyhex = (size_t)alen * 2;
			/* Guard against a malformed/absurd length that would overflow the
			 * hex buffer or a stack VLA. */
			if ((size_t)lastpos + bodyhex > (size_t)(size * 2)) {
				strcat(results, "/");
				unload_protocols(head);
				return 1;
			}
			char addrhex[bodyhex + 1];
			memset(addrhex, 0, sizeof(addrhex));
			memcpy(addrhex, &hex[lastpos], bodyhex);
			lastpos += bodyhex;

			strcat(results, "/");
			strcat(results, name);
			strcat(results, "/");
			if (strcmp(name, "ipfs") == 0 || strcmp(name, "p2p") == 0) {
				/* peer id: base58-encode the raw multihash bytes. */
				size_t num_bytes = 0;
				unsigned char* addrbuf = Hex_To_Var(addrhex, &num_bytes);
				size_t b58_size = num_bytes * 2 + 4;
				unsigned char b58[b58_size];
				memset(b58, 0, b58_size);
				unsigned char* ptr_b58 = b58;
				int rs = multiaddr_encoding_base58_encode(addrbuf, num_bytes, &ptr_b58, &b58_size);
				free(addrbuf);
				if (rs == 0) {
					unload_protocols(head);
					return 0;
				}
				strcat(results, (char*)b58);
			} else {
				/* string protocol (dns, dnsaddr, unix, ...): bytes are ASCII. */
				for (size_t i = 0; i < (size_t)alen; i++) {
					char cb[3] = { addrhex[2 * i], addrhex[2 * i + 1], '\0' };
					char c = (char)Hex_To_Int(cb);
					strncat(results, &c, 1);
				}
			}
			if (lastpos < size * 2)
				goto NAX;
		} else {
			/* Fixed-size address (size in bits; hex chars = size/4). */
			int addr_hexlen = protocol->size / 4;
			char address[addr_hexlen + 1];
			memset(address, 0, sizeof(address));
			memcpy(address, &hex[lastpos], addr_hexlen);
			lastpos += addr_hexlen;

			strcat(results, "/");
			strcat(results, name);
			strcat(results, "/");
			if (strcmp(name, "ip4") == 0) {
				strcat(results, int2ip(Hex_To_Int(address)));
			} else if (strcmp(name, "tcp") == 0 || strcmp(name, "udp") == 0) {
				char a[8];
				sprintf(a, "%lu", Hex_To_Int(address));
				strcat(results, a);
			}
			/* other fixed-size protocols: value not rendered (best effort) */
			if (lastpos < size * 2)
				goto NAX;
		}
	}
	strcat(results, "/");
	unload_protocols(head);
	return 1;
}
//

/**
 * Convert an address string to a byte representation
 * @param protocol the protocol to use
 * @param incoming the byte array
 * @param incoming_size the size of the byte array
 * @param results the results
 * @param results_size the size of the results
 * @returns the results array
 */
char* address_string_to_bytes(struct Protocol * protocol, const char *incoming, size_t incoming_size, char** results, int* results_size)
{
	static __thread char astb__stringy[800] = "\0";
	memset(astb__stringy, 0, 800);

	int code = 0;
	code = protocol->deccode;

	switch(code)
	{
		case 4://IPv4
		{
			char testip[16] = "\0";
			bzero(testip,16);
			/* bounded copy: a valid IPv4 string is at most 15 chars;
			 * anything longer must not reach is_valid_ipv4 (and must
			 * not overflow testip) */
			if (incoming == NULL || incoming_size == 0 || incoming_size >= sizeof(testip))
				return "ERR";
			memcpy(testip, incoming, incoming_size);
			testip[incoming_size] = '\0';
			if(is_valid_ipv4(testip)==1)
			{
				uint64_t iip = ip2int(incoming);
				strcpy(astb__stringy,Int_To_Hex(iip));
				protocol = NULL;
				*results = malloc(strlen(astb__stringy));
				memcpy(*results, astb__stringy, strlen(astb__stringy));
				*results_size = strlen(astb__stringy);
				return *results;
			}
			else
			{
				return "ERR";
			}
			break;
		}
		case 41://IPv6
		{
			struct in6_addr addr6;
			if (inet_pton(AF_INET6, incoming, &addr6) == 1)
			{
				int pos = 0;
				for (int i = 0; i < 16; i++) {
					pos += sprintf(&astb__stringy[pos], "%02x", ((unsigned char*)&addr6)[i]);
				}
				*results = malloc(strlen(astb__stringy) + 1);
				if (*results == NULL)
					return "ERR";
				memcpy(*results, astb__stringy, strlen(astb__stringy) + 1);
				*results_size = strlen(astb__stringy);
				return *results;
			}
			return "ERR";
			break;
		}
		case 6: //Tcp
		{
			if(incoming[0] != '\0' && strspn(incoming, "0123456789") == strlen(incoming)
					&& atoi(incoming) < 65536 && atoi(incoming) >= 0)
			{
				static __thread char himm_woot[5] = "\0";
				bzero(himm_woot, 5);
				strcpy(himm_woot, Int_To_Hex(atoi(incoming)));
				if(himm_woot[2] == '\0')
				{//manual switch
					char swap0='0';
					char swap1='0';
					char swap2=himm_woot[0];
					char swap3=himm_woot[1];
					himm_woot[0] = swap0;
					himm_woot[1] = swap1;
					himm_woot[2] = swap2;
					himm_woot[3] = swap3;
				}
				else if(himm_woot[3] == '\0')
				{
					char swap0='0';
					char swap1=himm_woot[0];
					char swap2=himm_woot[1];
					char swap3=himm_woot[2];
					himm_woot[0] = swap0;
					himm_woot[1] = swap1;
					himm_woot[2] = swap2;
					himm_woot[3] = swap3;
				}
				himm_woot[4]='\0';
				*results = malloc(5);
				*results_size = 5;
				memcpy(*results, himm_woot, 5);
				return *results;
			}
			else
			{
				return "ERR";
			}
			break;
		}
		case 273: //Udp
		{
			if(incoming[0] != '\0' && strspn(incoming, "0123456789") == strlen(incoming)
					&& atoi(incoming) < 65536 && atoi(incoming) >= 0)
			{
				static __thread char himm_woot2[5] = "\0";
				bzero(himm_woot2, 5);
				strcpy(himm_woot2, Int_To_Hex(atoi(incoming)));
				if(himm_woot2[2] == '\0')
				{//Manual Switch2be
					char swap0='0';
					char swap1='0';
					char swap2=himm_woot2[0];
					char swap3=himm_woot2[1];
					himm_woot2[0] = swap0;
					himm_woot2[1] = swap1;
					himm_woot2[2] = swap2;
					himm_woot2[3] = swap3;
				}
				else if(himm_woot2[3] == '\0')
				{//Manual switch
					char swap0='0';
					char swap1=himm_woot2[0];
					char swap2=himm_woot2[1];
					char swap3=himm_woot2[2];
					himm_woot2[0] = swap0;
					himm_woot2[1] = swap1;
					himm_woot2[2] = swap2;
					himm_woot2[3] = swap3;
				}
				himm_woot2[4]='\0';
				*results = malloc(5);
				*results_size = 5;
				memcpy(*results, himm_woot2, 5);
				return *results;
			}
			else
			{
				return "ERR";
			}
			break;
		}
		case 33://dccp
		{
			return "ERR";
		}
		case 132://sctp
		{
			return "ERR";
		}
		case 301://udt
		{
			return "ERR";
		}
		case 302://utp
		{
			return "ERR";
		}
		case 421://ipfs / p2p - base58 peer id (multihash)
		{
			// decode the base58 peer id to its raw multihash bytes
			char * incoming_copy = (char*)incoming;
			size_t incoming_copy_size = strlen(incoming_copy);
			size_t result_buffer_length = multiaddr_encoding_base58_decode_max_size((unsigned char*)incoming_copy);
			unsigned char result_buffer[result_buffer_length];
			unsigned char* ptr_to_result = result_buffer;
			memset(result_buffer, 0, result_buffer_length);
			int return_value = multiaddr_encoding_base58_decode(incoming_copy, incoming_copy_size, &ptr_to_result, &result_buffer_length);
			if (return_value == 0)
				return "ERR";

			/* multiaddr encodes the peer id as varint(byte_len) || raw bytes.
			 * (Previously this emitted varint(hex_char_count) with a buggy
			 * always-0x80 varint, i.e. double the correct length.) Build the
			 * hex: varint(byte_len) then each byte as two hex chars. */
			size_t blen = result_buffer_length;
			char lenhex[12];
			lenhex[0] = '\0';
			uint64_t lv = (uint64_t)blen;
			do {
				uint8_t b = (uint8_t)(lv & 0x7f);
				lv >>= 7;
				if (lv) b |= 0x80;
				char t[3]; sprintf(t, "%02x", b); strcat(lenhex, t);
			} while (lv);
			size_t bodyhex = blen * 2;
			*results_size = (int)(strlen(lenhex) + bodyhex + 1);
			*results = malloc(*results_size);
			if (*results == NULL)
				return "ERR";
			memset(*results, 0, *results_size);
			strcat(*results, lenhex);
			for (size_t i = 0; i < blen; i++) {
				char miu[3];
				sprintf(miu, "%02x", ptr_to_result[i]);
				strcat(*results, miu);
			}
			return *results;
		}
		case 480://http
		{
			return "ERR";
		}
		case 443://https
		{
			return "ERR";
		}
		case 477://ws
		{
			return "ERR";
		}
		case 444://onion
		{
			return "ERR";
		}
		case 275://libp2p-webrtc-star
		{
			return "ERR";
		}
		case 460://quic
		case 461://quic-v1
		case 448://tls
		case 454://noise
		case 465://webtransport
		case 478://wss
		case 290://p2p-circuit
		case 280://webrtc-direct
		case 281://webrtc
		{
			/* Marker protocols: no address component follows. */
			*results = malloc(1);
			if (*results == NULL)
				return "ERR";
			(*results)[0] = '\0';
			*results_size = 0;
			return *results;
		}
		case 53://dns
		case 54://dns4
		case 55://dns6
		case 56://dnsaddr
		case 400://unix
		case 449://sni
		case 466://certhash
		{
			/* Variable-length string address: varint(byte_len) || raw bytes,
			 * assembled here as hex for the caller's hex `processed` buffer.
			 * slen < 128 so the varint length is a single byte (no 0x80 bit). */
			size_t slen = strlen(incoming);
			if (slen == 0 || slen >= 128)
				return "ERR";
			char* hexout = (char*)malloc(2 + 2 * slen + 1);
			if (hexout == NULL)
				return "ERR";
			sprintf(hexout, "%02x", (unsigned)slen); /* 1-byte varint length */
			for (size_t i = 0; i < slen; i++)
				sprintf(hexout + 2 + 2 * i, "%02x", (unsigned char)incoming[i]);
			hexout[2 + 2 * slen] = '\0';
			*results = hexout;
			*results_size = 2 + 2 * slen;
			return *results;
		}
		default:
		{
			fprintf(stderr, "NO SUCH PROTOCOL!\n");
			return "ERR";
		}
	}
}

/**
 * convert a string address into bytes
 * @param finalbytes the destination
 * @param realbbsize the ultimate size of the destination
 * @param strx the incoming string
 * @param strsize the string length
 */
int string_to_bytes(uint8_t** finalbytes, size_t* realbbsize, const char* strx, size_t strsize)
{
	if(strx[0] != '/')
	{
		fprintf(stderr, "multiaddr:string_to_bytes: Error, must start with '/' : [%s].\n", strx);
		return 0;
	}

	//Initializing variables to store our processed HEX in:
	int malf=0; //In case something goes wrong this will be 1.
	char processed[800];//HEX CONTAINER
	bzero(processed,800);

	//Now Setting up variables for calculating which is the first
	//and second word:
	int firstorsecond = 1; //1=Protocol && 2 = Address

	// copy input so as to not harm it
	char pstring[strsize + 1];
	strcpy(pstring,strx);

	// load up the list of protocols
	struct ProtocolListItem* head = NULL;
	load_protocols(&head);

	//Starting to extract words and process them:
	char * wp;
	char * end;
	wp=strtok_r(pstring,"/",&end);
	struct Protocol * protx;
	while(wp)
	{
		if(firstorsecond==1)//This is the Protocol
		{
			protx = proto_with_name(head, wp);
			if(protx != NULL)
			{
				append_code_varint_hex(processed, (uint64_t)protx->deccode);
				if (protx->size == 0)
					firstorsecond = 1; // no address for this protocol
				else
					firstorsecond=2;//Since the next word will be an address
			}
			else
			{
				fprintf(stderr, "\nNo such protocol: %s\n\n", wp);
				malf=1;
				break;
			}
		}
		else//This is the address
		{
			char* s_to_b = NULL;
			int s_to_b_size = 0;
			if( strcmp(address_string_to_bytes(protx, wp,strlen(wp), &s_to_b, &s_to_b_size), "ERR") == 0)
			{
				malf = 1;
			}
			else
			{
				int temp_size = strlen(processed);
				strncat(processed, s_to_b, s_to_b_size);
				processed[temp_size + s_to_b_size] = 0;
				free(s_to_b);
			}
			protx=NULL;//Since right now it doesn't need that assignment anymore.
			firstorsecond=1;//Since the next word will be an protocol
		}
		wp=strtok_r(NULL,"/",&end);
	}
	protx=NULL;
	unload_protocols(head);

	/* firstorsecond != 1: trailing delimiter left an address-taking protocol
	 * (e.g. "/ip4/127.0.0.1/tcp/") without its address token. */
	if(malf==1 || firstorsecond != 1)
	{
		return 0;
	}
	else
	{
		*finalbytes = Hex_To_Var(processed, realbbsize);
		return 1;
	}
}

