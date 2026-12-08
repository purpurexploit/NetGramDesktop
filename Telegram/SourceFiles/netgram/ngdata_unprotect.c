#include <windows.h>
#include <wincrypt.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
	if (argc != 2) return 2;
	FILE *file = fopen(argv[1], "rb");
	if (!file) return 3;
	if (fseek(file, 0, SEEK_END) != 0) { fclose(file); return 4; }
	const long length = ftell(file);
	if (length < 8 || length > 4096 || fseek(file, 0, SEEK_SET) != 0) {
		fclose(file);
		return 4;
	}
	BYTE *bytes = malloc((size_t)length);
	if (!bytes) { fclose(file); return 5; }
	const int readOk = fread(bytes, 1, (size_t)length, file) == (size_t)length;
	fclose(file);
	if (!readOk || memcmp(bytes, "NGP3", 4) != 0) {
		SecureZeroMemory(bytes, (size_t)length);
		free(bytes);
		return 6;
	}
	static const BYTE domain[] = "NetGram.LocalKey.v3";
	DATA_BLOB input = { (DWORD)(length - 4), bytes + 4 };
	DATA_BLOB entropy = { (DWORD)(sizeof(domain) - 1), (BYTE *)domain };
	DATA_BLOB output = { 0, NULL };
	const BOOL opened = CryptUnprotectData(
		&input, NULL, &entropy, NULL, NULL,
		CRYPTPROTECT_UI_FORBIDDEN, &output);
	SecureZeroMemory(bytes, (size_t)length);
	free(bytes);
	if (!opened || output.cbData != 32 || !output.pbData) {
		if (output.pbData) {
			SecureZeroMemory(output.pbData, output.cbData);
			LocalFree(output.pbData);
		}
		return 7;
	}
	const int writeOk = fwrite("NGK1", 1, 4, stdout) == 4
		&& fwrite(output.pbData, 1, 32, stdout) == 32
		&& fflush(stdout) == 0;
	SecureZeroMemory(output.pbData, output.cbData);
	LocalFree(output.pbData);
	return writeOk ? 0 : 8;
}
