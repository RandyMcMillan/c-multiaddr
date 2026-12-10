#pragma once

#include "multiaddr/multiaddr.h"
#include "multiaddr/varhexutils.h"

/* Modern libp2p multiaddr protocols that were previously unparseable
 * (p2p-circuit, tls, noise, wss, dns*, webrtc*, webtransport). Each must at
 * least parse (string -> bytes) without error. */
int test_new_protocols_parse() {
	const char* addrs[] = {
		"/ip4/1.2.3.4/tcp/4001/p2p/QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG/p2p-circuit/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
		"/ip4/1.2.3.4/tcp/4001/tls/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
		"/ip4/1.2.3.4/tcp/4001/noise/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
		"/dns4/example.com/tcp/443/wss/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
		"/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
		"/ip4/1.2.3.4/udp/4001/quic-v1/webtransport/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
	};
	int ok = 1;
	for (size_t i = 0; i < sizeof(addrs) / sizeof(addrs[0]); i++) {
		struct MultiAddress* ma = multiaddress_new_from_string(addrs[i]);
		if (ma == NULL) {
			fprintf(stderr, "failed to parse: %s\n", addrs[i]);
			ok = 0;
		} else {
			multiaddress_free(ma);
		}
	}
	return ok;
}

/* Golden bytes: protocol codes must be encoded as varints (multiaddr spec).
 * Verifies the corrected canonical codes (udp=273, p2p=421, quic-v1=461) and
 * multi-byte varint codes (p2p-circuit=290, tls=448). */
int test_varint_code_bytes() {
	struct { const char* addr; const char* tail_hex; } cases[] = {
		{ "/ip4/1.2.3.4/tcp/4001",             "0401020304060fa1" },
		{ "/ip4/1.2.3.4/udp/4001",             "040102030491020fa1" },   /* udp=273 -> 91 02 */
		{ "/ip4/1.2.3.4/tcp/4001/p2p-circuit", "0401020304060fa1a202" }, /* p2p-circuit=290 -> a2 02 */
		{ "/ip4/1.2.3.4/tcp/4001/tls",         "0401020304060fa1c003" }, /* tls=448 -> c0 03 */
		{ "/ip4/1.2.3.4/udp/4001/quic-v1",     "040102030491020fa1cd03" }, /* quic-v1=461 -> cd 03 */
	};
	int ok = 1;
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		struct MultiAddress* ma = multiaddress_new_from_string(cases[i].addr);
		if (ma == NULL) { ok = 0; continue; }
		char got[256]; got[0] = '\0';
		for (size_t b = 0; b < ma->bsize; b++) { char t[3]; sprintf(t, "%02x", ma->bytes[b]); strcat(got, t); }
		if (strcmp(got, cases[i].tail_hex) != 0) {
			fprintf(stderr, "%s: got %s want %s\n", cases[i].addr, got, cases[i].tail_hex);
			ok = 0;
		}
		multiaddress_free(ma);
	}
	return ok;
}

int test_new_like_libp2p() {
	int retVal = 0;
	char* ip = "10.211.55.2";
	int port = 4001;
	char str[strlen(ip) + 50];
	sprintf(str, "/ip4/%s/tcp/%d/", ip, port);
	struct MultiAddress* ma_string = multiaddress_new_from_string(str);
	// convert to binary
	struct MultiAddress* ma_binary = multiaddress_new_from_bytes(ma_string->bytes, ma_string->bsize);
	if (strcmp(ma_string->string, ma_binary->string) != 0) {
		fprintf(stderr, "%s does not equal %s\n", ma_string->string, ma_binary->string);
		goto exit;
	}

	retVal = 1;
	exit:
	multiaddress_free(ma_string);
	multiaddress_free(ma_binary);
	return retVal;
}

int test_new_from_string() {
	struct MultiAddress* a = multiaddress_new_from_string("/ip4/127.0.0.1/tcp/8080/");
	printf("Number of Bytes: %lu, Bytes: ", a->bsize);
	for(int i = 0; i < a->bsize; i++) {
		printf("%02x ", a->bytes[i]);
	}
	printf(" End of bytes\n");
	multiaddress_free(a);
	return 1;
}

int test_full() {
	char addrstr[100];
	strcpy(addrstr,"/ip4/192.168.1.1/");
	printf("INITIAL: %s\n",addrstr);
	struct MultiAddress* a;
	a= multiaddress_new_from_string(addrstr);
	unsigned char* tmp = Var_To_Hex((char*)a->bytes, a->bsize);
	printf("TEST BYTES: %s\n", tmp);
	free(tmp);

	//Remember, Decapsulation happens from right to left, never in reverse!

	printf("A STRING:%s\n",a->string);
	multiaddress_encapsulate(a,"/udp/3333/");
	printf("A STRING ENCAPSULATED:%s\n",a->string);
	tmp = Var_To_Hex((char*)a->bytes, a->bsize);
	printf("TEST BYTES: %s\n", tmp);
	free(tmp);
	multiaddress_decapsulate(a,"udp");
	printf("A STRING DECAPSULATED UDP:%s\n",a->string);
	tmp = Var_To_Hex((char*)a->bytes, a->bsize);
	printf("TEST BYTES: %s\n", tmp);
	free(tmp);
	multiaddress_encapsulate(a,"/udp/3333/");
	printf("A STRING ENCAPSULATED UDP: %s\n",a->string);
	multiaddress_encapsulate(a,"/ipfs/QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG");
	printf("A STRING ENCAPSULATED IPFS:%s\n",a->string);
	tmp = Var_To_Hex((char*)a->bytes, a->bsize);
	printf("TEST BYTES: %s\n", tmp);
	free(tmp);
	printf("TEST BYTE SIZE: %lu\n",a->bsize);

	struct MultiAddress* beta;
	beta = multiaddress_new_from_bytes(a->bytes,a->bsize);
	printf("B STRING: %s\n",beta->string);

	multiaddress_free(a);
	multiaddress_free(beta);
	return 1;
}

int test_hex_to_var() {
	size_t d;
	unsigned char* result = Hex_To_Var("04", &d);
	if (d != 1)
		return 0;
	if (result[0] != 4)
		return 0;

	if (result != NULL)
		free(result);
	return 1;
}

int test_int_to_hex() {
	int val = 2555351;
	char* result = Int_To_Hex(val);
	int retVal = Hex_To_Int(result);
	if (retVal != val)
		return 0;
	return 1;
}

int test_multiaddr_utils() {
	int retVal = 0;
	struct MultiAddress* addr = multiaddress_new_from_string("/ip4/127.0.0.1/tcp/4001/");
	if (!multiaddress_is_ip(addr)) {
		fprintf(stderr, "The address should be an IP\n");
		return 0;
	}
	char* ip = NULL;
	multiaddress_get_ip_address(addr, &ip);
	if (ip == NULL) {
		fprintf(stderr, "get_ip_address returned NULL\n");
		goto exit;
	}
	if(strcmp(ip, "127.0.0.1") != 0) {
		fprintf(stderr, "ip addresses are not equal\n");
		goto exit;
	}
	int port = multiaddress_get_ip_port(addr);
	if (port != 4001) {
		fprintf(stderr, "port incorrect. %d was returned instead of %d\n", port, 4001);
		goto exit;
	}

	retVal = 1;
	exit:
	if (ip != NULL)
		free(ip);
	if (addr != NULL)
		multiaddress_free(addr);
	return retVal;
}

int test_multiaddr_peer_id() {
	char* orig_address = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
	char full_string[255];
	char* result = NULL;
	char* bytes = NULL;
	int retVal = 0, port = 0;
	struct MultiAddress *addr = NULL, *addr2 = NULL;

	sprintf(full_string, "/ip4/127.0.0.1/tcp/4001/ipfs/%s/", orig_address);

	addr = multiaddress_new_from_string(full_string);

	result = multiaddress_get_peer_id(addr);

	if (result == NULL || strcmp(result, orig_address) != 0)
		goto exit;

	free(result);
	result = NULL;

	// switch to bytes and back again to verify the peer id follows...

	// 1. display the original bytes
	result = (char*)Var_To_Hex((char*)addr->bytes, addr->bsize);
	fprintf(stderr, "Original Bytes: %s\n", result);
	free(result);
	result = NULL;

	// make a new MultiAddress from bytes
	bytes = malloc(addr->bsize);
	memcpy(bytes, addr->bytes, addr->bsize);
	addr2 = multiaddress_new_from_bytes((unsigned char*)bytes, addr->bsize);

	free(bytes);
	bytes = NULL;

	// 2. Display the resultant bytes
	result = (char*)Var_To_Hex((char*)addr2->bytes, addr2->bsize);
	fprintf(stderr, "New      Bytes: %s\n", result);
	free(result);
	result = NULL;

	if (strcmp(full_string, addr2->string) != 0) {
		fprintf(stderr, "Original string was %s but new string is %s\n", full_string, addr2->string);
		goto exit;
	}

	port = multiaddress_get_ip_port(addr2);
	if (port != 4001) {
		fprintf(stderr, "Original string had port 4001, but now reporting %d\n", port);
		goto exit;
	}

	result = multiaddress_get_peer_id(addr2);
	if (strcmp(result, orig_address) != 0) {
		fprintf(stderr, "New peer id %s does not match %s", result, orig_address);
		goto exit;
	}
	free(result);
	result = NULL;

	retVal = 1;
	exit:
	if (addr != NULL)
		multiaddress_free(addr);
	if (addr2 != NULL)
		multiaddress_free(addr2);
	if (result != NULL)
		free(result);
	if (bytes != NULL)
		free(bytes);
	return retVal;
}

int test_multiaddr_get_peer_id() {
	const char* orig_address = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
	char full_string[255] = "";
	char* result = NULL;
	int retVal = 0;
	struct MultiAddress *addr = NULL;

	sprintf(full_string, "/ip4/127.0.0.1/tcp/4001/ipfs/%s/", orig_address);

	addr = multiaddress_new_from_string(full_string);

	result = multiaddress_get_peer_id(addr);

	if (result == NULL)
		goto exit;

	if (strcmp(orig_address, result) != 0)
		goto exit;

	retVal = 1;
	exit:
	multiaddress_free(addr);
	free(result);
	result = NULL;
	return retVal;
}

int test_multiaddr_bytes() {
	int retVal = 0;
	char* orig_address = "/ip4/127.0.0.1/tcp/4001/";
	struct MultiAddress *orig = NULL, *result = NULL;

	orig = multiaddress_new_from_string(orig_address);

	result = multiaddress_new_from_bytes(orig->bytes, orig->bsize);

	if (strcmp(orig_address, result->string) != 0) {
		fprintf(stderr, "%s does not equal %s\n", orig_address, result->string);
		goto exit;
	}

	retVal = 1;
	exit:
	if (orig != NULL)
		multiaddress_free(orig);
	if (result != NULL)
		multiaddress_free(result);
	return retVal;

}

/* Port 0 (ephemeral bind) is valid for tcp/udp; negative, non-numeric, and
 * >65535 ports stay rejected. */
int test_ephemeral_port_zero() {
	const char* good[] = {
		"/ip4/127.0.0.1/tcp/0",
		"/ip4/127.0.0.1/udp/0",
		"/ip4/127.0.0.1/tcp/0/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
	};
	const char* bad[] = {
		"/ip4/127.0.0.1/tcp/-1",
		"/ip4/127.0.0.1/tcp/65536",
		"/ip4/127.0.0.1/tcp/abc",
		"/ip4/127.0.0.1/tcp/",
	};
	int ok = 1;
	for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
		struct MultiAddress* ma = multiaddress_new_from_string(good[i]);
		if (ma == NULL || multiaddress_get_ip_port(ma) != 0) {
			fprintf(stderr, "expected port 0 to parse: %s\n", good[i]);
			ok = 0;
		}
		if (ma != NULL)
			multiaddress_free(ma);
	}
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		struct MultiAddress* ma = multiaddress_new_from_string(bad[i]);
		if (ma != NULL) {
			fprintf(stderr, "expected invalid port to be rejected: %s\n", bad[i]);
			multiaddress_free(ma);
			ok = 0;
		}
	}
	return ok;
}

