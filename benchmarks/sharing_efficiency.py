"""Measures storage efficiency of ZeroVault key-wrapping sharing vs naive file duplication."""

import json


def calculate_sharing_efficiency(file_size_bytes: int = 50 * 1024 * 1024, wrapped_key_bytes: int = 512) -> list[dict]:
    """Compare S3+DB footprint for 1 shared 50 MiB ciphertext across N recipients."""
    rows = []
    for recipients in (1, 10, 100, 1000):
        naive_bytes = file_size_bytes * (1 + recipients)
        zerovault_s3_bytes = file_size_bytes
        zerovault_key_bytes = wrapped_key_bytes * (1 + recipients)
        zerovault_total = zerovault_s3_bytes + zerovault_key_bytes
        savings_pct = ((naive_bytes - zerovault_total) / naive_bytes) * 100.0
        rows.append(
            {
                "recipients": recipients,
                "naive_duplication_mib": round(naive_bytes / (1024 * 1024), 2),
                "zerovault_s3_mib": round(zerovault_s3_bytes / (1024 * 1024), 2),
                "zerovault_wrapped_keys_kib": round(zerovault_key_bytes / 1024, 2),
                "zerovault_total_mib": round(zerovault_total / (1024 * 1024), 4),
                "storage_savings_percent": round(savings_pct, 4),
            }
        )
    return rows


if __name__ == "__main__":
    print(json.dumps(calculate_sharing_efficiency(), indent=2))
