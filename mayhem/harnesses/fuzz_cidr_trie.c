/*
 * libFuzzer harness for cidr-trie.c, the parser behind graftcp's -b/-w IP list
 * files (load_ip_file feeds each trimmed line to cidr_trie_insert_str).
 *
 * Input layout: text part, optionally followed by a NUL byte and a binary part.
 *   - text part: newline-separated CIDR entries; each line is NUL-terminated and
 *     inserted with cidr_trie_insert_str(), like load_ip_file does.
 *   - binary part: consumed in 17-byte records: 1 selector byte (even = IPv4
 *     lookup on the next 4 bytes, odd = IPv6 lookup on the next 16 bytes).
 * All state (the trie) is created and freed per input.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "cidr-trie.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const uint8_t *nul = memchr(data, '\0', size);
	size_t text_len = nul ? (size_t)(nul - data) : size;
	cidr_trie_t *trie = cidr_trie_new();
	char *text;

	if (trie == NULL)
		return 0;
	text = malloc(text_len + 1);
	if (text == NULL) {
		cidr_trie_free(trie);
		return 0;
	}
	memcpy(text, data, text_len);
	text[text_len] = '\0';

	int value = 1;
	char *line = text;
	while (line != NULL) {
		char *next = strchr(line, '\n');
		if (next != NULL)
			*next++ = '\0';
		if (*line != '\0')
			cidr_trie_insert_str(trie, line, value);
		value = value % 7 + 1;
		line = next;
	}

	if (nul != NULL) {
		const uint8_t *p = nul + 1;
		size_t left = size - text_len - 1;

		while (left >= 17) {
			if ((p[0] & 1) == 0) {
				uint32_t ip;
				memcpy(&ip, p + 1, sizeof(ip));
				(void)cidr4_trie_lookup(trie, ip);
			} else {
				(void)cidr6_trie_lookup(trie, p + 1);
			}
			p += 17;
			left -= 17;
		}
	}

	free(text);
	cidr_trie_free(trie);
	return 0;
}
