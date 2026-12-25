# Test samples

Don't commit malware or raw EICAR files here — Windows Defender will delete them
and complain.

If you want to test detection locally:

1. Create a harmless file (e.g. `dummy.txt`), compute its SHA-256, and temporarily
   add `<sha256>;100;MyTest` to `data/hashes.txt`.
2. Run `python -m sentinel scan samples/dummy.txt`.
3. Remove the test entry afterward.

For real EICAR testing, exclude this folder temporarily or run inside a VM.
