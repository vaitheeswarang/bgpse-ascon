from experiments import parse_sts

SAMPLE = """------------------------------------------------------------------------------
RESULTS FOR THE UNIFORMITY OF P-VALUES AND THE PROPORTION OF PASSING SEQUENCES
------------------------------------------------------------------------------
   generator is <data.bin>
------------------------------------------------------------------------------
 C1  C2  C3  C4  C5  C6  C7  C8  C9 C10  P-VALUE  PROPORTION  STATISTICAL TEST
------------------------------------------------------------------------------
 11  10   7  10   8  12  10  11   9  12  0.834308    99/100      Frequency
  8  10  11   9  12   9  10  11  10  10  0.437274    98/100      BlockFrequency
  4  20   7  10   8   9  10   9   9  14  0.000012    90/100   *  CumulativeSums
 10  10   9  10  10  10  10  11  10  10  0.500000   100/100      NonOverlappingTemplate
 10  10   9  10  10  10  10  11  10  10  0.020000    96/100   *  NonOverlappingTemplate
"""


def test_parse_and_evaluate():
    rows = parse_sts.parse_report(SAMPLE)
    assert len(rows) == 5 and rows[0]["test"] == "Frequency" and rows[0]["passed"] == 99 and rows[2]["star"]
    ev = {r["test"]: r for r in parse_sts.evaluate(rows)}
    assert ev["Frequency"]["rows_failing"] == 0
    assert ev["CumulativeSums"]["rows_failing"] == 1          # proportion 0.90 and p < 0.0001
    assert ev["NonOverlappingTemplate"]["rows"] == 2 and ev["NonOverlappingTemplate"]["rows_failing"] == 1


def test_real_sts_failing_row_format():
    # arcetri/sts prints a star after the p-value and after the proportion for failing rows
    line = " 10   0   1   0   0   0   1   0   0   0  0.000000 *    2/12   *\t Frequency"
    rows = parse_sts.parse_report(line)
    assert len(rows) == 1 and rows[0]["passed"] == 2 and rows[0]["total"] == 12 and rows[0]["star"]
    assert parse_sts.evaluate(rows)[0]["rows_failing"] == 1
