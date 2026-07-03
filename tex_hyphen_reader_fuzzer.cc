// tex-hyphen HyphenReader fuzzer for OpenHarmony third-party security audit.
// Fuzz target: feed arbitrary bytes as a compiled .hpb binary file and load it
// with HyphenReader, then hyphenate a test word. This avoids the exit(-1) in
// HyphenProcessor::WriteUniqueRules and focuses on binary parsing paths.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <vector>

#include "hyphen_pattern.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Cap input size to keep single runs fast.
  if (size > 65536)
    return 0;

  const char* tmpdir = getenv("TMPDIR");
  if (!tmpdir)
    tmpdir = "/tmp";

  char hpb_path[256];
  snprintf(hpb_path, sizeof(hpb_path), "%s/tex_hyphen_hpb_XXXXXX", tmpdir);

  int fd = mkstemp(hpb_path);
  if (fd < 0)
    return 0;
  if (write(fd, data, size) != static_cast<ssize_t>(size)) {
    close(fd);
    unlink(hpb_path);
    return 0;
  }
  close(fd);

  OHOS::Hyphenate::HyphenReader reader;
  std::vector<uint16_t> word = OHOS::Hyphenate::ConvertToUtf16("hyphenation");
  reader.Read(hpb_path, word);

  unlink(hpb_path);
  return 0;
}
