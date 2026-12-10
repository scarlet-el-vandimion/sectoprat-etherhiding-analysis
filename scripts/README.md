# Scripts

Static decoders for the artifact set. Nothing here executes a sample.

Dependencies:

- Python 3.9+
- `dnfile` (only for `decode_pg_strings.py`)
- PowerShell 5.1+ or PowerShell 7 (for the `.ps1` scripts)

Typical order:

```
python decode_autoit_rc4.py --log bachelor.log --cfg Analyst041.cfg --outdir .
python unpack_shellcode.py --input Bachelor_decoded.bin --output inner_payload.bin
python decode_pg_strings.py --shellcode Bachelor_decoded.bin
powershell -File decode_pg_aes.ps1
powershell -File query_contract.ps1
```

`inner_payload.bin` is a live .NET PE. Some AV products block reading it from
disk; prefer the in-memory path used by `decode_pg_strings.py`.

`query_contract.ps1` performs a read-only `eth_call`. It contains no wallet
logic and sends no transaction.
