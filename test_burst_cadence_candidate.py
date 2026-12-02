"""Regression: historical four-byte 'candidate' is official stock restoration.

No archived live image is needed. Execute exact official instructions and an
explicitly constructed historical four-byte mutation. This mutation is NOT stock
and is never emitted as a firmware artifact. Synthetic table row is intentional.
"""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / "tests"))
from lens_unlock_replay import CP, builder

SITES = (0x554F9C, 0x554FB6, 0x554FD0, 0x554FEA)
STOCK_BRANCHES = (0x42, 0x35, 0x28, 0x1B)
HISTORICAL_BRANCHES = (0x48, 0x3B, 0x2E, 0x21)


class HistoricalCadenceTests(unittest.TestCase):
    def test_candidate_restores_official_stock_not_an_unlock(self):
        stock = builder.STOCK_CPAPP.read_bytes()
        builder.verify_stock(stock)
        mutant = bytearray(stock)
        for va, official, historical in zip(SITES, STOCK_BRANCHES, HISTORICAL_BRANCHES):
            off = va - builder.CP_LOAD_BASE
            self.assertEqual(stock[off:off+2], bytes([official, 0xE7]))
            mutant[off] = historical
        original, modified = CP(stock), CP(bytes(mutant))
        count = 0
        for selector in range(4):
            for boost in (0, 1):
                for rate in (5,10,15,20,30,60,120):
                    # Equivalent synthetic 66-ms entries for every selected fallback table.
                    for vm in (original,modified):
                        vm.cadence(rate, selector, floor=8, boost=boost)
                        vm.cadence_tables(8, fallback=(66,66,66,8))
                        # Hi+ fallback shares the lower-bound table, so use 8 ms there.
                    a=original.run(0x554D54,0x2140000)
                    b=modified.run(0x554D54,0x2140000)
                    self.assertEqual(a,max(1000//rate,8))
                    self.assertEqual(b,max(1000//rate,8) if boost else (8 if selector==3 else 66))
                    count+=1
        print(f"{count} stock-vs-historical-mutation cases: four-byte restoration is NOT a stock unlock")


if __name__ == "__main__":
    unittest.main(verbosity=2)
