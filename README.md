# CryptoBench

Benchmarks of classical and post-quantum cryptographic algorithms (key establishment,
digital signatures, authenticated encryption) using Python's `pyca/cryptography`.
Modern Cryptography project, SETU.

**Author:** Olawale Omonira (GitHub: rotiwhales)

## Reproduce

```bash
python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python my_project.py results/run-1
python analyse.py results/run-1 "Usual machine, mains power"
python analyse.py results/run-2 "Second environment, battery + Low Power Mode"
```

`analyse.py` writes `kem_table.csv`, `signature_table.csv`, `aead_table.csv`,
`tables.md` (all three tables, 3 significant figures, times in ms) and
`kem_plot.png`, `signature_plot.png`, `aead_plot.png` into the run directory.
Medians and IQRs leave out run 0 and use `statistics.quantiles(n=4)`.

The benchmark itself uses only `cryptography` and the Python standard library;
`pandas` and `matplotlib` are used only for the tables and plots.

## Layout

| Path | Contents |
|---|---|
| `my_project.py` | Benchmark script; writes `raw.csv` to the directory given on the command line |
| `analyse.py` | Computes tables (median, IQR) and plots from `raw.csv` |
| `results/run-1/` | Usual machine: `raw.csv`, `environment.txt` |
| `results/run-2/` | Second environment: `raw.csv`, `environment.txt` |

## Environments

- **Run 1 (usual machine):** see `results/run-1/environment.txt`
- **Run 2 (second environment):** see `results/run-2/environment.txt`
