/*
  Author:  Pate Williams (c) 1997
  Modified for Windows CLI utility

  SEAL (Software-optimized Encryption Algorithm).
  See "Handbook of Applied Cryptography" by Alfred
  J. Menezes et al 6.4.1 Section pages 213 - 216.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifdef _WIN32
#include <io.h>
#include <fcntl.h>
#endif

#define SEAL_KEYSTREAM_SIZE 4096  /* 1024 * 4 bytes */
#define VERSION "1.0.0"

typedef unsigned char uchar;
typedef unsigned long ulong;

struct SHA_1_struct {
  ulong A, B, C, D, E, H1, H2, H3, H4, H5;
};

ulong f(ulong u, ulong v, ulong w)
{
  return (u & v) | (~u & w);
}

ulong g(ulong u, ulong v, ulong w)
{
  return (u & v) | (u & w) | (v & w);
}

ulong h(ulong u, ulong v, ulong w)
{
  return u ^ v ^ w;
}

ulong LeftShift(ulong x, int number)
/* left circular shift number bits */
{
  return (x << number) | (x >> (32 - number));
}

ulong RightShift(ulong x, int number)
/* right circular shift number bits */
{
  return (x >> number) | (x << (32 - number));
}

void Round(int j_min, ulong y, ulong *X,
           struct SHA_1_struct *data,
           ulong (*z)(ulong, ulong, ulong))
{
  int j;
  ulong t;

  for (j = j_min; j < j_min + 20; j++) {
    t = LeftShift(data->A, 5) + z(data->B, data->C, data->D)
      + data->E + X[j] + y;
    data->E = data->D;
    data->D = data->C;
    data->C = LeftShift(data->B, 30);
    data->B = data->A;
    data->A = t;
  }
}

void SEAL_table_generation(ulong i, ulong *a, ulong *Gai)
{
  int j;
  static ulong y1 = 0x5a827999ul, y2 = 0x6ed9eba1ul,
               y3 = 0x8f1bbcdcul, y4 = 0xca62c1d6ul;
  struct SHA_1_struct data;
  ulong X[80];

  data.H1 = a[0];
  data.H2 = a[1];
  data.H3 = a[2];
  data.H4 = a[3];
  data.H5 = a[4];
  data.A = data.H1;
  data.B = data.H2;
  data.C = data.H3;
  data.D = data.H4;
  data.E = data.H5;
  memset(X, 0, 64);
  X[0] = i;
  for (j = 16; j < 80; j++)
    X[j] = LeftShift(X[j - 3] ^ X[j - 8] ^ X[j - 14] ^ X[j - 16], 1);
  Round( 0, y1, X, &data, f);
  Round(20, y2, X, &data, h);
  Round(40, y3, X, &data, g);
  Round(60, y4, X, &data, h);
  data.H1 += data.A;
  data.H2 += data.B;
  data.H3 += data.C;
  data.H4 += data.D;
  data.H5 += data.E;
  Gai[0] = data.H1;
  Gai[1] = data.H2;
  Gai[2] = data.H3;
  Gai[3] = data.H4;
  Gai[4] = data.H5;
}

void SEAL_initialize(ulong n, ulong l, ulong *A, ulong *B,
                     ulong *C, ulong *D, ulong *n1, ulong *n2,
                     ulong *n3, ulong *n4, ulong *R, ulong *T)
{
  ulong P, j, l4 = l * 4;

  *A = n ^ R[l4];
  *B = RightShift(n,  8) ^ R[l4 + 1];
  *C = RightShift(n, 16) ^ R[l4 + 2];
  *D = RightShift(n, 24) ^ R[l4 + 3];
  for (j = 0; j < 2; j++) {
    P = *A & 0x7fcul;
    *B += T[P / 4];
    *A = RightShift(*A, 9);
    P = *B & 0x7fcul;
    *C += T[P / 4];
    *B = RightShift(*B, 9);
    P = *C & 0x7fcul;
    *D += T[P / 4];
    *C = RightShift(*C, 9);
    P = *D & 0x7fcul;
    *A += T[P / 4];
    *D = RightShift(*D, 9);
  }
  *n1 = *D, *n2 = *B, *n3 = *A, *n4 = *C;
  P = *A & 0x7fcul;
  *B += T[P / 4];
  *A = RightShift(*A, 9);
  P = *B & 0x7fcul;
  *C += T[P / 4];
  *B = RightShift(*B, 9);
  P = *C & 0x7fcul;
  *D += T[P / 4];
  *C = RightShift(*C, 9);
  P = *D & 0x7fcul;
  *A += T[P / 4];
  *D = RightShift(*D, 9);
}

void SEAL(ulong *a, ulong n, ulong *y)
{
  ulong A, B, C, D, P, Q, i4, n1, n2, n3, n4, *p = y;
  ulong i, j, k, l, Gai[5], R[16], S[256], T[512];

  for (i = 0; i < 510; i += 5)
    SEAL_table_generation(i / 5, a, &T[i]);
  SEAL_table_generation(510 / 5, a, Gai);
  T[510] = Gai[0];
  T[511] = Gai[1];
  SEAL_table_generation((0x00001000ul - 1ul) / 5, a, Gai);
  for (j = 0; j < 4; j++)
    S[j] = Gai[j + 1];
  for (j = 4; j < 254; j += 5) {
    i = (0x00001000 + j) / 5;
    SEAL_table_generation(i, a, &S[j]);
  }
  SEAL_table_generation((254ul + 0x00001000) /5, a, Gai);
  S[254] = Gai[0];
  S[255] = Gai[1];
  SEAL_table_generation((0x00002000ul - 2) / 5, a, Gai);
  R[0] = Gai[2];
  R[1] = Gai[3];
  R[2] = Gai[4];
  for (k = 3; k < 13; k += 5) {
    i = (0x00002000 + k) / 5;
    SEAL_table_generation(i, a, &R[k]);
  }
  SEAL_table_generation((13 + 0x00002000ul) / 5, a, Gai);
  R[13] = Gai[0];
  R[14] = Gai[1];
  R[15] = Gai[2];
  for (l = 0; l < 4; l++) {
    SEAL_initialize(n, l, &A, &B, &C, &D, &n1, &n2, &n3, &n4, R, T);
    for (i = 0; i < 64; i++) {
      P = A & 0x7fcul;
      B += T[P / 4];
      A = RightShift(A, 9);
      B ^= A;
      Q = B & 0x7fcul;
      C ^= T[Q / 4];
      B = RightShift(B, 9);
      C += B;
      P = (P + C) & 0x7fcul;
      D += T[P / 4];
      C = RightShift(C, 9);
      D ^= C;
      Q = (Q + D) & 0x7fcul;
      A ^= T[Q / 4];
      D = RightShift(D, 9);
      A += D;
      P = (P + A) & 0x7fcul;
      B ^= T[P / 4];
      A = RightShift(A, 9);
      Q = (Q + B) & 0x7fcul;
      C += T[Q / 4];
      B = RightShift(B, 9);
      P = (P + C) & 0x7fcul;
      D ^= T[P / 4];
      C = RightShift(C, 9);
      Q = (Q + D) & 0x7fcul;
      A += T[Q / 4];
      D = RightShift(D, 9);
      i4 = i * 4;
      *p = B + S[i4], p++;
      *p = C ^ S[i4 + 1], p++;
      *p = D + S[i4 + 2], p++;
      *p = A ^ S[i4 + 3], p++;
      if (i & 1) {
        A += n3;
        C += n4;
      }
      else {
        A += n1;
        C += n2;
      }
    }
  }
}

/* Derive 160-bit key from string password */
void derive_key(const char *password, ulong *key)
{
  int i, len = strlen(password);
  ulong hash[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 
                   0x10325476, 0xc3d2e1f0};
  
  /* Simple key derivation: mix password bytes into hash */
  for (i = 0; i < len; i++) {
    hash[i % 5] = hash[i % 5] ^ (password[i] << ((i * 7) % 32));
    hash[i % 5] = (hash[i % 5] << 13) | (hash[i % 5] >> 19);
    hash[i % 5] ^= 0x5a827999;
  }
  
  /* Mix all bytes more */
  for (i = 0; i < len; i++) {
    hash[(i + 2) % 5] += (ulong)password[i];
    hash[(i + 3) % 5] ^= (ulong)password[i] * 0x01010101;
  }
  
  memcpy(key, hash, 5 * sizeof(ulong));
}

/* Encrypt or decrypt file using SEAL */
int seal_file(const char *input_file, const char *output_file, 
              const char *password, int verbose)
{
  FILE *in, *out;
  ulong key[5], keystream[1024];
  uchar *buffer, *keystream_bytes;
  size_t bytes_read, bytes_processed = 0;
  ulong n = 0;
  int result = 0;
  
  buffer = (uchar*)malloc(SEAL_KEYSTREAM_SIZE);
  keystream_bytes = (uchar*)keystream;
  
  if (!buffer) {
    fprintf(stderr, "Error: Memory allocation failed\n");
    return 1;
  }
  
  derive_key(password, key);
  
  in = fopen(input_file, "rb");
  if (!in) {
    fprintf(stderr, "Error: Cannot open input file '%s'\n", input_file);
    free(buffer);
    return 1;
  }
  
  out = fopen(output_file, "wb");
  if (!out) {
    fprintf(stderr, "Error: Cannot create output file '%s'\n", output_file);
    fclose(in);
    free(buffer);
    return 1;
  }
  
  if (verbose) {
    printf("Processing file: %s -> %s\n", input_file, output_file);
  }
  
  while ((bytes_read = fread(buffer, 1, SEAL_KEYSTREAM_SIZE, in)) > 0) {
    /* Generate keystream for this block */
    SEAL(key, n, keystream);
    
    /* XOR with keystream */
    for (size_t i = 0; i < bytes_read; i++) {
      buffer[i] ^= keystream_bytes[i];
    }
    
    /* Write encrypted/decrypted data */
    if (fwrite(buffer, 1, bytes_read, out) != bytes_read) {
      fprintf(stderr, "Error: Write failed\n");
      result = 1;
      break;
    }
    
    bytes_processed += bytes_read;
    n++;  /* Increment nonce for next block */
    
    if (verbose && (bytes_processed % (SEAL_KEYSTREAM_SIZE * 10) == 0)) {
      printf("Processed: %lu bytes\n", (unsigned long)bytes_processed);
    }
  }
  
  if (verbose) {
    printf("Total processed: %lu bytes\n", (unsigned long)bytes_processed);
  }
  
  fclose(in);
  fclose(out);
  free(buffer);
  
  return result;
}

void print_usage(const char *program_name)
{
  printf("SEAL Encryption Utility v%s\n", VERSION);
  printf("SEAL (Software-optimized Encryption Algorithm)\n");
  printf("Based on code from Bruce Schneier's Applied Cryptography\n\n");
  printf("Usage: %s <command> <input_file> <output_file> <password>\n\n", program_name);
  printf("Commands:\n");
  printf("  encrypt    Encrypt input file\n");
  printf("  decrypt    Decrypt input file (same as encrypt for stream cipher)\n");
  printf("  help       Show this help message\n\n");
  printf("Options:\n");
  printf("  -v, --verbose    Show progress information\n\n");
  printf("Examples:\n");
  printf("  %s encrypt data.txt data.enc mypassword\n", program_name);
  printf("  %s decrypt data.enc data.txt mypassword\n", program_name);
  printf("  %s encrypt file.bin file.enc.bin secret123 -v\n", program_name);
}

int main(int argc, char *argv[])
{
#ifdef _WIN32
  /* Set binary mode for stdin/stdout on Windows */
  _setmode(_fileno(stdin), _O_BINARY);
  _setmode(_fileno(stdout), _O_BINARY);
#endif

  int verbose = 0;
  int command_idx = 1;
  
  /* Parse verbose flag */
  if (argc > 1 && (strcmp(argv[1], "-v") == 0 || strcmp(argv[1], "--verbose") == 0)) {
    verbose = 1;
    command_idx = 2;
  }
  
  if (argc < command_idx + 1) {
    print_usage(argv[0]);
    return 1;
  }
  
  if (strcmp(argv[command_idx], "help") == 0 || 
      strcmp(argv[command_idx], "--help") == 0 ||
      strcmp(argv[command_idx], "-h") == 0) {
    print_usage(argv[0]);
    return 0;
  }
  
  if (strcmp(argv[command_idx], "encrypt") != 0 && 
      strcmp(argv[command_idx], "decrypt") != 0) {
    fprintf(stderr, "Error: Invalid command '%s'\n", argv[command_idx]);
    fprintf(stderr, "Use 'help' for usage information\n");
    return 1;
  }
  
  if (argc < command_idx + 4) {
    fprintf(stderr, "Error: Missing arguments\n");
    print_usage(argv[0]);
    return 1;
  }
  
  const char *input_file = argv[command_idx + 1];
  const char *output_file = argv[command_idx + 2];
  const char *password = argv[command_idx + 3];
  
  if (strlen(password) == 0) {
    fprintf(stderr, "Error: Password cannot be empty\n");
    return 1;
  }
  
  int result = seal_file(input_file, output_file, password, verbose);
  
  if (result == 0) {
    if (verbose) {
      printf("Success: Operation completed\n");
    }
  }
  
  return result;
}