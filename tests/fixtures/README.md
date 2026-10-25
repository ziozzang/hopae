# Compressed input fixture

`bomb-1mib.gz` is a deterministic gzip stream of 1,048,576 ASCII `A` bytes,
created with Python `gzip.compress(..., mtime=0)`. Its compressed size is 1,052
bytes. The security regression checks rejection before decompression; it never
allocates the expanded data in the server. No 1 GiB allocation is performed.
