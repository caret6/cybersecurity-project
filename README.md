# Cryptographic Hashing & Attack Demo

## Description

This repo contains an interactive Python demo showing fundamental properties of
cryptographic hash functions and their vulnerabilities at low bit-lengths. We
implemented both pre-image and collision attacks to test against a custom naive
hash function as well as established functions (`MD5`, `SHA-1`, `SHA-256`).

## Prerequisites

- Python 3.10 or higher (tested on Python 3.14)

## Running the Demo

- Run `python demo.py` in your terminal to run the full demo.
- To run a specific part of the demo, run `python demo.py --part {1,2,3,4}`

## Project Organization

| File            | Description                                            |
| :-------------- | :----------------------------------------------------- |
| `naive_hash.py` | Naive hash, truncated `hashlib` wrapper, and utilities |
| `attacks.py`    | Pre-image and collision attack implementations         |
| `demo.py`       | CLI demo runner and benchmarking functions             |
