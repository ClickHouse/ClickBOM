window.BENCHMARK_DATA = {
  "lastUpdate": 1798456393555,
  "repoUrl": "https://github.com/ClickHouse/ClickBOM",
  "entries": {
    "Benchmark": [
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "2b959fc806a0e7433ab61589d3bdf0697ab5f905",
          "message": "test: fix benchmark\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-10-25T16:52:41-05:00",
          "tree_id": "d183dd7ee213fa155313d318e918137dd528a15b",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/2b959fc806a0e7433ab61589d3bdf0697ab5f905"
        },
        "date": 1761429216903,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9297,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125852 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9297,
            "unit": "ns/op",
            "extra": "125852 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125852 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125852 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "0cd7d4d9885448070aa4951d965577499b91af43",
          "message": "test: fix security check\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-10-25T17:09:15-05:00",
          "tree_id": "f6bac4f4dcda9a893c34e8aacb62502ac3de0d9c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/0cd7d4d9885448070aa4951d965577499b91af43"
        },
        "date": 1761430219129,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9287,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "123212 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9287,
            "unit": "ns/op",
            "extra": "123212 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "123212 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "123212 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "3568d114747f24bae3ddded8d321cd7f7da8787e",
          "message": "chore(feature/go): Init (#51)\n\n* chore(feature/go): Init\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* go\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* Dockerfile\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* .golangci\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* validation not defined\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* regexp and strings not used\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* io undefined\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: pre-commit\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: pre-commit\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: pre-commit\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: pre-commit\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: pre-commit\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: lint\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: docker build\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* test: e2e\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* test: fix benchmark\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* test: fix benchmark\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* test: fix security check\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n---------\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-10-25T17:15:07-05:00",
          "tree_id": "f6bac4f4dcda9a893c34e8aacb62502ac3de0d9c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/3568d114747f24bae3ddded8d321cd7f7da8787e"
        },
        "date": 1761430554587,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9308,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127689 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9308,
            "unit": "ns/op",
            "extra": "127689 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127689 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127689 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "4ac5c9d6b95495755203ee98256c7acfc6ff0099",
          "message": "chore(feature/go): License Mapper\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-10-27T14:03:30-04:00",
          "tree_id": "fab107a7f2c56eda8d4528f007048b20c58d9b21",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/4ac5c9d6b95495755203ee98256c7acfc6ff0099"
        },
        "date": 1761588268632,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9264,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124090 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9264,
            "unit": "ns/op",
            "extra": "124090 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124090 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124090 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "5b3636db01c76d4eef6560db63bb212cdc24b7a9",
          "message": "chore(feature/go): License Mapper (#54)\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-10-27T15:33:19-04:00",
          "tree_id": "fab107a7f2c56eda8d4528f007048b20c58d9b21",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/5b3636db01c76d4eef6560db63bb212cdc24b7a9"
        },
        "date": 1761593646475,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9674,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "123913 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9674,
            "unit": "ns/op",
            "extra": "123913 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "123913 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "123913 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "953e3263fb940861964e6ecced7045e8a27d85ae",
          "message": "chore(feature/go): Trivy Integration\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-10-29T12:05:41-04:00",
          "tree_id": "edb9fe794c0921a1123c03d6a8eb4bf446bca935",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/953e3263fb940861964e6ecced7045e8a27d85ae"
        },
        "date": 1761754010915,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9416,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124401 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9416,
            "unit": "ns/op",
            "extra": "124401 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124401 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124401 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "5e441d0370dafc80b0c8361159ae8d33ff008212",
          "message": "fix(debug): extract from wrapper function\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-07T10:58:52-05:00",
          "tree_id": "241377affd970c870e393f9c67d6a352ea5f89e6",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/5e441d0370dafc80b0c8361159ae8d33ff008212"
        },
        "date": 1762531191714,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9240,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126114 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9240,
            "unit": "ns/op",
            "extra": "126114 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126114 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126114 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "3b433f5931a8705307fde2ea70f3b7763bfcba45",
          "message": "fix(debug): extract json from zip\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-07T11:34:32-05:00",
          "tree_id": "68db887d9c625e095c3fa9182e41d7f2664e329e",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/3b433f5931a8705307fde2ea70f3b7763bfcba45"
        },
        "date": 1762533337882,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9542,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124845 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9542,
            "unit": "ns/op",
            "extra": "124845 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124845 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124845 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "e36ba6e38d94c06e49defb456406f309b4d80397",
          "message": "fix(debug): remove debug print of sbom\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-07T11:41:47-05:00",
          "tree_id": "a2d3aad3b9be1876ba976cdc0713a047915b6997",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/e36ba6e38d94c06e49defb456406f309b4d80397"
        },
        "date": 1762533763908,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9269,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126127 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9269,
            "unit": "ns/op",
            "extra": "126127 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126127 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126127 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "96277d6adeddae027310dff8ba2a0d72e2dbc8a3",
          "message": "fix(aws): Some inputs are not longer required\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-07T16:35:39-05:00",
          "tree_id": "a51b7d591cd3ced311e5cc6bb44760b46c22745d",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/96277d6adeddae027310dff8ba2a0d72e2dbc8a3"
        },
        "date": 1762551391903,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9375,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126417 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9375,
            "unit": "ns/op",
            "extra": "126417 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126417 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126417 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "4f25ce4756796cea87d05a8723ad3d5864b0e131",
          "message": "fix(aws): Some inputs are not longer required\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-07T16:42:49-05:00",
          "tree_id": "e87a5e659b603aa3badefeffed3a97c13a4553c5",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/4f25ce4756796cea87d05a8723ad3d5864b0e131"
        },
        "date": 1762551828656,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9232,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126802 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9232,
            "unit": "ns/op",
            "extra": "126802 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126802 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126802 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "7fec6436589f110dc4de59822f779dae322eae90",
          "message": "fix: add trivy to config validation\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-13T17:22:34-05:00",
          "tree_id": "4addda13f3f9087c92108671f68dc2940e26ef0f",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/7fec6436589f110dc4de59822f779dae322eae90"
        },
        "date": 1763072621659,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9291,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124942 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9291,
            "unit": "ns/op",
            "extra": "124942 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124942 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124942 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "faf30d7fc67888d9d1d4f178486159a946051399",
          "message": "fix: add trivy to config validation\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-13T17:26:13-05:00",
          "tree_id": "492a8b671c4601561905330fe687976976b9236a",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/faf30d7fc67888d9d1d4f178486159a946051399"
        },
        "date": 1763072830247,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9292,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127683 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9292,
            "unit": "ns/op",
            "extra": "127683 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127683 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127683 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "d8526dd97341f34d03358b3102357af6e0442785",
          "message": "fix: add trivy to config validation\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-13T17:33:05-05:00",
          "tree_id": "602c174c2ed1eea7a5833a1c51fe3b68375d1695",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/d8526dd97341f34d03358b3102357af6e0442785"
        },
        "date": 1763073251734,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9676,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124484 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9676,
            "unit": "ns/op",
            "extra": "124484 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124484 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124484 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "100d2b5222db206693fda3bde38b61332ea29bc8",
          "message": "fix: ecr auth\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T15:46:18-05:00",
          "tree_id": "f83e5c58a075a979ea3ae26007099c5274a5839a",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/100d2b5222db206693fda3bde38b61332ea29bc8"
        },
        "date": 1763153242375,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9343,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124340 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9343,
            "unit": "ns/op",
            "extra": "124340 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124340 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124340 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "667ce8111f7122fc7d816c6734328d18d6260cbe",
          "message": "fix: trivy clickhouse table name\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T18:05:05-05:00",
          "tree_id": "b0c58a1398a53d62bbc5f9fbb3cf7d19169f6a79",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/667ce8111f7122fc7d816c6734328d18d6260cbe"
        },
        "date": 1763161566883,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9304,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126288 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9304,
            "unit": "ns/op",
            "extra": "126288 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126288 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126288 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "e7ee3274beb46bc9c9b3f9ef454534bbf2c704b7",
          "message": "feat: ability to do application scope reports\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T20:54:34-05:00",
          "tree_id": "e7e1e667f01e2a9e678d00b691d5088c9ae0b1ef",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/e7ee3274beb46bc9c9b3f9ef454534bbf2c704b7"
        },
        "date": 1763171735491,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9338,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "123786 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9338,
            "unit": "ns/op",
            "extra": "123786 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "123786 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "123786 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "22a8ea1ba4ec09bd463d67b01c674f0c439be815",
          "message": "fix: i don't think org uuid is always required\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T21:04:54-05:00",
          "tree_id": "20c03f4436f0a67167b48ff937b166441a1f4450",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/22a8ea1ba4ec09bd463d67b01c674f0c439be815"
        },
        "date": 1763172360371,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9304,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126046 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9304,
            "unit": "ns/op",
            "extra": "126046 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126046 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126046 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "745a1df6072ab062bcf7d12c1b729026d0afde40",
          "message": "fix: if no projectUuids are provided\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T21:11:27-05:00",
          "tree_id": "84df60830f7aea00c156a69830a75ecd8987b006",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/745a1df6072ab062bcf7d12c1b729026d0afde40"
        },
        "date": 1763172745539,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5279,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "213306 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5279,
            "unit": "ns/op",
            "extra": "213306 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "213306 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "213306 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "f4836d19d963931a8f21c1c765f6050f62cab439",
          "message": "fix: mend-project-uuids\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T21:34:21-05:00",
          "tree_id": "894690dad588794ace0cb3ea8eb763ae6a02854c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/f4836d19d963931a8f21c1c765f6050f62cab439"
        },
        "date": 1763174119501,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9413,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124786 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9413,
            "unit": "ns/op",
            "extra": "124786 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124786 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124786 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "400b32d757bc17e91feadcd31dd6574b6dad18d4",
          "message": "fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T21:47:11-05:00",
          "tree_id": "77781ac2428efcf019f40a33d2273cf3e968a60e",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/400b32d757bc17e91feadcd31dd6574b6dad18d4"
        },
        "date": 1763174889988,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9292,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125618 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9292,
            "unit": "ns/op",
            "extra": "125618 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125618 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125618 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "fe1fe95b8a231064a6fbf3eef2c14e332220dc78",
          "message": "fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T21:51:30-05:00",
          "tree_id": "0e7dbdac58a51e4747a81c37e8d036e726cbd4e0",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/fe1fe95b8a231064a6fbf3eef2c14e332220dc78"
        },
        "date": 1763175149193,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9341,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125292 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9341,
            "unit": "ns/op",
            "extra": "125292 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125292 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125292 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "dd7ea7d19f25085a650b1ac7a09d37b42c55b268",
          "message": "fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T21:54:10-05:00",
          "tree_id": "732a6f86f3341ba1033e400705489c2e7026a091",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/dd7ea7d19f25085a650b1ac7a09d37b42c55b268"
        },
        "date": 1763175307490,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9359,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124011 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9359,
            "unit": "ns/op",
            "extra": "124011 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124011 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124011 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "7d693a494915be21439deb9fa20fb5a01b6035fb",
          "message": "fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T21:56:10-05:00",
          "tree_id": "644b3ccb4cd3e43705e829885f98a3ed7d1de03c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/7d693a494915be21439deb9fa20fb5a01b6035fb"
        },
        "date": 1763175427155,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9351,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124695 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9351,
            "unit": "ns/op",
            "extra": "124695 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124695 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124695 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "9f47927607c8eafa32c81501b600cf8376699a5c",
          "message": "fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T22:02:19-05:00",
          "tree_id": "19ad7af9c245e238f22396183e9c86f06d87b216",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/9f47927607c8eafa32c81501b600cf8376699a5c"
        },
        "date": 1763175795122,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9302,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124568 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9302,
            "unit": "ns/op",
            "extra": "124568 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124568 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124568 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "5cbe317c60aec555091a2f73007ed63e9e673bf1",
          "message": "fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T22:05:21-05:00",
          "tree_id": "2998ba4b57b0dfc88fdf24815b02288960813375",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/5cbe317c60aec555091a2f73007ed63e9e673bf1"
        },
        "date": 1763175980034,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9395,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "122769 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9395,
            "unit": "ns/op",
            "extra": "122769 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "122769 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "122769 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "c9adcf81ec0161e62bcc585c78f617a8333b0eda",
          "message": "fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T22:10:41-05:00",
          "tree_id": "19ad7af9c245e238f22396183e9c86f06d87b216",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/c9adcf81ec0161e62bcc585c78f617a8333b0eda"
        },
        "date": 1763176300701,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9426,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124513 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9426,
            "unit": "ns/op",
            "extra": "124513 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124513 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124513 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "80055ec51305f7e84ea03e514e86f3010f104dbe",
          "message": "fix: stuff\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T22:47:33-05:00",
          "tree_id": "4a05b43be9d967da3b4dafd1ecbaf6f3593174fb",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/80055ec51305f7e84ea03e514e86f3010f104dbe"
        },
        "date": 1763178517287,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9427,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125126 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9427,
            "unit": "ns/op",
            "extra": "125126 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125126 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125126 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "88b80be48024568dc50034029e65d5bbd7e7e9c5",
          "message": "feat: add merge\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T23:09:31-05:00",
          "tree_id": "1a024682d642a37a3bf0384873314041318f2bbf",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/88b80be48024568dc50034029e65d5bbd7e7e9c5"
        },
        "date": 1763179827702,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9407,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "123650 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9407,
            "unit": "ns/op",
            "extra": "123650 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "123650 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "123650 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "e7a5e5e0f0fd036d4012719cbd43bd9622b395a9",
          "message": "feat: add merge\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T23:24:55-05:00",
          "tree_id": "e99a5bf064c2ebb543ee860e0941527c5b6b6ca8",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/e7a5e5e0f0fd036d4012719cbd43bd9622b395a9"
        },
        "date": 1763180755054,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9209,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125359 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9209,
            "unit": "ns/op",
            "extra": "125359 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125359 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125359 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "4547913aa66c7f27ddf4c2adb322fdcee02054bf",
          "message": "feat: add merge\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T23:27:25-05:00",
          "tree_id": "f8fbcbb574f50bd7eab781e72c384fc498eb629c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/4547913aa66c7f27ddf4c2adb322fdcee02054bf"
        },
        "date": 1763180902518,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9424,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124198 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9424,
            "unit": "ns/op",
            "extra": "124198 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124198 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124198 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "7b39d425ff9868c6c760d6748c6cdb472696dacf",
          "message": "fix: lint\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T23:45:43-05:00",
          "tree_id": "34213c278ec752eedaf0980f45cfe74080d6ca5c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/7b39d425ff9868c6c760d6748c6cdb472696dacf"
        },
        "date": 1763182004455,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9217,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127818 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9217,
            "unit": "ns/op",
            "extra": "127818 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127818 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127818 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "d9247c392fc47c00bb929fa8c2e824fc440f7e1a",
          "message": "chore(feature/go): Trivy Integration (#55)\n\n* chore(feature/go): Trivy Integration\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix(debug): extract from wrapper function\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix(debug): extract json from zip\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix(debug): remove debug print of sbom\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix(aws): Some inputs are not longer required\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix(aws): Some inputs are not longer required\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: add trivy to config validation\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: add trivy to config validation\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: add trivy to config validation\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: ecr auth\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: trivy clickhouse table name\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* feat: ability to do application scope reports\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: i don't think org uuid is always required\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: if no projectUuids are provided\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: mend-project-uuids\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: stuff\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* feat: add merge\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* feat: add merge\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* feat: add merge\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* feat: add merge\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: lint\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n---------\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-11-14T23:51:21-05:00",
          "tree_id": "34213c278ec752eedaf0980f45cfe74080d6ca5c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/d9247c392fc47c00bb929fa8c2e824fc440f7e1a"
        },
        "date": 1763182326950,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9284,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127168 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9284,
            "unit": "ns/op",
            "extra": "127168 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127168 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127168 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "9c5d8e8025179eae0a814e1caf2b4340d09ddb29",
          "message": "feat(go): License Updates and Test Migrations\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-12-14T21:47:48-05:00",
          "tree_id": "8959a42cc8f70f1838d55a1c03d9632aca8ad1c3",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/9c5d8e8025179eae0a814e1caf2b4340d09ddb29"
        },
        "date": 1765766924144,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9205,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126799 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9205,
            "unit": "ns/op",
            "extra": "126799 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126799 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126799 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "1aadf4f580e777b36d961864a3b3140457acb3ca",
          "message": "feat(go): License Updates and Test Migrations\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2025-12-14T21:53:39-05:00",
          "tree_id": "88e77495d0211cc6a5531489838d89c4ac1244a2",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/1aadf4f580e777b36d961864a3b3140457acb3ca"
        },
        "date": 1765767276824,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9308,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125546 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9308,
            "unit": "ns/op",
            "extra": "125546 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125546 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125546 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "feede275309ea32ddb771f98c1f5316a1c25485d",
          "message": "chore: more licenses\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2026-01-11T17:09:21-05:00",
          "tree_id": "f171d393de0b35d994f993c6b1b8efde486640d1",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/feede275309ea32ddb771f98c1f5316a1c25485d"
        },
        "date": 1768169412409,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5387,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "216871 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5387,
            "unit": "ns/op",
            "extra": "216871 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "216871 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "216871 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "4ee8fc7f013befdb84e69427d27ae52966f05b09",
          "message": "fix: merged problem\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>",
          "timestamp": "2026-01-12T20:08:20-05:00",
          "tree_id": "ee7d0c8b7f555b1edadf3730eb14963887e52ca4",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/4ee8fc7f013befdb84e69427d27ae52966f05b09"
        },
        "date": 1768266560093,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9219,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127209 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9219,
            "unit": "ns/op",
            "extra": "127209 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127209 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127209 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "7cfbdf8da87ee4b34d459827bf259e75f824de66",
          "message": "Merge branch 'main' into feature/go-complete-migration",
          "timestamp": "2026-05-13T10:50:39-04:00",
          "tree_id": "6535cb906a7915582d9670200145470bf1c01cc2",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/7cfbdf8da87ee4b34d459827bf259e75f824de66"
        },
        "date": 1778683939269,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8898,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "132042 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8898,
            "unit": "ns/op",
            "extra": "132042 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "132042 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "132042 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "9866a6b828b92afc786d0454a95354f8674244f9",
          "message": "feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T11:00:21-04:00",
          "tree_id": "5c3b8fd3a7f562019b4bc3db402ff1e1185ce67a",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/9866a6b828b92afc786d0454a95354f8674244f9"
        },
        "date": 1778684479989,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11738,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "106006 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11738,
            "unit": "ns/op",
            "extra": "106006 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "106006 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "106006 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "7ba6f554015f1435416393c07d8f1051850fb16a",
          "message": "feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T11:03:49-04:00",
          "tree_id": "e088fea96d0e6e5a0630cbac430df28c4a43d544",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/7ba6f554015f1435416393c07d8f1051850fb16a"
        },
        "date": 1778684685926,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9772,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126007 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9772,
            "unit": "ns/op",
            "extra": "126007 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126007 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126007 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "cdf36137a52c2a0fe23544f11f75b213a6ea8da1",
          "message": "feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T11:08:05-04:00",
          "tree_id": "990cbc433518c6d40a19df3d12b1e2516757203f",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/cdf36137a52c2a0fe23544f11f75b213a6ea8da1"
        },
        "date": 1778684942571,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11642,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "103483 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11642,
            "unit": "ns/op",
            "extra": "103483 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "103483 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "103483 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "60b4f11d3ebc7921b66332830b822c7f1e935fd7",
          "message": "feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T11:14:25-04:00",
          "tree_id": "c9c15495356b11ae9c73fdf2c19e4a161563a47c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/60b4f11d3ebc7921b66332830b822c7f1e935fd7"
        },
        "date": 1778685316635,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9276,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126291 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9276,
            "unit": "ns/op",
            "extra": "126291 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126291 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126291 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "e48f51c5eb45880da21e4f8cfb6419598716e178",
          "message": "feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T11:20:14-04:00",
          "tree_id": "432011e33a6d6b550af0dc94629e82aa618025c0",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/e48f51c5eb45880da21e4f8cfb6419598716e178"
        },
        "date": 1778685678807,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9273,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "129880 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9273,
            "unit": "ns/op",
            "extra": "129880 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "129880 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "129880 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "077c4357c8d98b90c03c9cd8ab65a5870a48a6c1",
          "message": "feat(parity): close bashgo gaps before merging feature/go-complete-migration (#63)\n\n* Bump actions/download-artifact from 5 to 6 in /.github/workflows (#53)\n\nBumps [actions/download-artifact](https://github.com/actions/download-artifact) from 5 to 6.\n- [Release notes](https://github.com/actions/download-artifact/releases)\n- [Commits](https://github.com/actions/download-artifact/compare/v5...v6)\n\n---\nupdated-dependencies:\n- dependency-name: actions/download-artifact\n  dependency-version: '6'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>\n\n* Bump actions/upload-artifact from 4 to 5 in /.github/workflows (#52)\n\nBumps [actions/upload-artifact](https://github.com/actions/upload-artifact) from 4 to 5.\n- [Release notes](https://github.com/actions/upload-artifact/releases)\n- [Commits](https://github.com/actions/upload-artifact/compare/v4...v5)\n\n---\nupdated-dependencies:\n- dependency-name: actions/upload-artifact\n  dependency-version: '5'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>\n\n* Bump actions/checkout from 5 to 6 in /.github/workflows (#56)\n\nBumps [actions/checkout](https://github.com/actions/checkout) from 5 to 6.\n- [Release notes](https://github.com/actions/checkout/releases)\n- [Changelog](https://github.com/actions/checkout/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/actions/checkout/compare/v5...v6)\n\n---\nupdated-dependencies:\n- dependency-name: actions/checkout\n  dependency-version: '6'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n---------\n\nSigned-off-by: dependabot[bot] <support@github.com>\nSigned-off-by: Julio Jimenez <julio@julioj.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-05-13T11:24:59-04:00",
          "tree_id": "432011e33a6d6b550af0dc94629e82aa618025c0",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/077c4357c8d98b90c03c9cd8ab65a5870a48a6c1"
        },
        "date": 1778685953454,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9310,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127882 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9310,
            "unit": "ns/op",
            "extra": "127882 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127882 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127882 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "e8a0e952f4e10026a5e92ca511be72389edce52d",
          "message": "feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T11:39:20-04:00",
          "tree_id": "a18709dfd92abb2a0cf010cc6ea7b744144a39bd",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/e8a0e952f4e10026a5e92ca511be72389edce52d"
        },
        "date": 1778686821159,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11677,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "101498 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11677,
            "unit": "ns/op",
            "extra": "101498 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "101498 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "101498 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "4dbd51b526a4da3a8dfbbe9531910dc7af969d94",
          "message": "feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T11:44:02-04:00",
          "tree_id": "6669aa58b782c1501ebd79f554397c238177996f",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/4dbd51b526a4da3a8dfbbe9531910dc7af969d94"
        },
        "date": 1778687092788,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5800,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "208501 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5800,
            "unit": "ns/op",
            "extra": "208501 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "208501 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "208501 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "18bd4421f86fb70dffd6120c787d71e73926f2d3",
          "message": "feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T11:45:00-04:00",
          "tree_id": "877f6a4177ec34edb3aa133ffafa90516906c14e",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/18bd4421f86fb70dffd6120c787d71e73926f2d3"
        },
        "date": 1778687156617,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9344,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "128643 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9344,
            "unit": "ns/op",
            "extra": "128643 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "128643 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "128643 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "75fa68ef7ab94c322143a3a9626c6b53bbee6b4c",
          "message": "Potential fix for pull request finding\n\nCo-authored-by: Copilot Autofix powered by AI <175728472+Copilot@users.noreply.github.com>",
          "timestamp": "2026-05-13T11:49:14-04:00",
          "tree_id": "215d69ed6272f75dcf7a7b6c1884f9290db5a513",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/75fa68ef7ab94c322143a3a9626c6b53bbee6b4c"
        },
        "date": 1778687382773,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9505,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127466 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9505,
            "unit": "ns/op",
            "extra": "127466 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127466 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127466 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "2d8da79bf1b02ad739b62b9cc40dd6507f57f7ec",
          "message": "Potential fix for pull request finding\n\nCo-authored-by: Copilot Autofix powered by AI <175728472+Copilot@users.noreply.github.com>",
          "timestamp": "2026-05-13T11:50:03-04:00",
          "tree_id": "d0d9ec9a191c7a867c5e4f9132711902c4e5775f",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/2d8da79bf1b02ad739b62b9cc40dd6507f57f7ec"
        },
        "date": 1778687433298,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9202,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "130701 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9202,
            "unit": "ns/op",
            "extra": "130701 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "130701 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "130701 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "9e58c605a6f906527a13bfa27ae350441f2c04dd",
          "message": "feat(go): Migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T12:09:38-04:00",
          "tree_id": "38a2198d6992ea67f5b71321a125cc8dfa8fd4ae",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/9e58c605a6f906527a13bfa27ae350441f2c04dd"
        },
        "date": 1778688621756,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9504,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126282 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9504,
            "unit": "ns/op",
            "extra": "126282 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126282 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126282 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "9d2dfeb15daa3e8050cb4d0d4d4617d5916327c7",
          "message": "feat(go): Migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T12:12:16-04:00",
          "tree_id": "22f77ef76ad4dceade8cb407e34395651ef94afb",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/9d2dfeb15daa3e8050cb4d0d4d4617d5916327c7"
        },
        "date": 1778688789685,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9390,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127534 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9390,
            "unit": "ns/op",
            "extra": "127534 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127534 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127534 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "6c101f54152ed5d5aa62cfb682adfe716a617ac3",
          "message": "feat(go): Migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T12:21:52-04:00",
          "tree_id": "7d6075bd5ee4ef4995967ef9a4f37cd493f23821",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/6c101f54152ed5d5aa62cfb682adfe716a617ac3"
        },
        "date": 1778689372165,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9338,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "128418 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9338,
            "unit": "ns/op",
            "extra": "128418 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "128418 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "128418 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b18f7bafb1b9a22d539f162009adb272d03e6fab",
          "message": "feat(go): Migration (#64)\n\n* chore(feature/go): Init (#51)\n\n* chore(feature/go): Init\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* go\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* Dockerfile\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* .golangci\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* validation not defined\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* regexp and strings not used\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* io undefined\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: pre-commit\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: pre-commit\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: pre-commit\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: pre-commit\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: pre-commit\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: integration test\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: lint\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: docker build\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* test: e2e\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* test: fix benchmark\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* test: fix benchmark\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* test: fix security check\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n---------\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* chore(feature/go): License Mapper (#54)\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* chore(feature/go): Trivy Integration (#55)\n\n* chore(feature/go): Trivy Integration\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix(debug): extract from wrapper function\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix(debug): extract json from zip\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix(debug): remove debug print of sbom\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix(aws): Some inputs are not longer required\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix(aws): Some inputs are not longer required\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: add trivy to config validation\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: add trivy to config validation\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: add trivy to config validation\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: ecr auth\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: trivy clickhouse table name\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* feat: ability to do application scope reports\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: i don't think org uuid is always required\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: if no projectUuids are provided\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: mend-project-uuids\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: maxDepthLevel\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: stuff\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* feat: add merge\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* feat: add merge\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* feat: add merge\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* feat: add merge\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* fix: lint\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n---------\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration (#63)\n\n* Bump actions/download-artifact from 5 to 6 in /.github/workflows (#53)\n\nBumps [actions/download-artifact](https://github.com/actions/download-artifact) from 5 to 6.\n- [Release notes](https://github.com/actions/download-artifact/releases)\n- [Commits](https://github.com/actions/download-artifact/compare/v5...v6)\n\n---\nupdated-dependencies:\n- dependency-name: actions/download-artifact\n  dependency-version: '6'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>\n\n* Bump actions/upload-artifact from 4 to 5 in /.github/workflows (#52)\n\nBumps [actions/upload-artifact](https://github.com/actions/upload-artifact) from 4 to 5.\n- [Release notes](https://github.com/actions/upload-artifact/releases)\n- [Commits](https://github.com/actions/upload-artifact/compare/v4...v5)\n\n---\nupdated-dependencies:\n- dependency-name: actions/upload-artifact\n  dependency-version: '5'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>\n\n* Bump actions/checkout from 5 to 6 in /.github/workflows (#56)\n\nBumps [actions/checkout](https://github.com/actions/checkout) from 5 to 6.\n- [Release notes](https://github.com/actions/checkout/releases)\n- [Changelog](https://github.com/actions/checkout/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/actions/checkout/compare/v5...v6)\n\n---\nupdated-dependencies:\n- dependency-name: actions/checkout\n  dependency-version: '6'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* feat(parity): close bashgo gaps before merging feature/go-complete-migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n---------\n\nSigned-off-by: dependabot[bot] <support@github.com>\nSigned-off-by: Julio Jimenez <julio@julioj.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>\n\n* Potential fix for pull request finding\n\nCo-authored-by: Copilot Autofix powered by AI <175728472+Copilot@users.noreply.github.com>\n\n* Potential fix for pull request finding\n\nCo-authored-by: Copilot Autofix powered by AI <175728472+Copilot@users.noreply.github.com>\n\n* feat(go): Migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* feat(go): Migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* feat(go): Migration\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n---------\n\nSigned-off-by: Julio Jimenez <julio@clickhouse.com>\nSigned-off-by: dependabot[bot] <support@github.com>\nSigned-off-by: Julio Jimenez <julio@julioj.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>\nCo-authored-by: Copilot Autofix powered by AI <175728472+Copilot@users.noreply.github.com>",
          "timestamp": "2026-05-13T12:28:53-04:00",
          "tree_id": "523730bdd6e412093d7410bd824ff66053e8c12a",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/b18f7bafb1b9a22d539f162009adb272d03e6fab"
        },
        "date": 1778689773363,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11338,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "104188 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11338,
            "unit": "ns/op",
            "extra": "104188 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "104188 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "104188 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a3cfd1db83e4ec18c92000c277ee1fe0f2fa934b",
          "message": "Bump actions/checkout from 5 to 6 in /.github/workflows\n\nBumps [actions/checkout](https://github.com/actions/checkout) from 5 to 6.\n- [Release notes](https://github.com/actions/checkout/releases)\n- [Changelog](https://github.com/actions/checkout/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/actions/checkout/compare/v5...v6)\n\n---\nupdated-dependencies:\n- dependency-name: actions/checkout\n  dependency-version: '6'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T16:29:54Z",
          "tree_id": "ce7f1951f14319ffc91e678d93ace05197f869f0",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/a3cfd1db83e4ec18c92000c277ee1fe0f2fa934b"
        },
        "date": 1778689846448,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9353,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "129247 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9353,
            "unit": "ns/op",
            "extra": "129247 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "129247 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "129247 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "23c9fa30b7f6c469c5231c2db9d5705e3e146eec",
          "message": "Bump codecov/codecov-action from 4 to 6 in /.github/workflows\n\nBumps [codecov/codecov-action](https://github.com/codecov/codecov-action) from 4 to 6.\n- [Release notes](https://github.com/codecov/codecov-action/releases)\n- [Changelog](https://github.com/codecov/codecov-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/codecov/codecov-action/compare/v4...v6)\n\n---\nupdated-dependencies:\n- dependency-name: codecov/codecov-action\n  dependency-version: '6'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T16:30:00Z",
          "tree_id": "175bc2df483c974d29a169b8bd2ec50916af18c9",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/23c9fa30b7f6c469c5231c2db9d5705e3e146eec"
        },
        "date": 1778689848908,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8784,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "132016 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8784,
            "unit": "ns/op",
            "extra": "132016 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "132016 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "132016 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "1828f400defa3f89d35f96c2d3fdef2041795a6b",
          "message": "Bump golang from 1.25.10-alpine3.22 to 1.26.3-alpine3.22\n\nBumps golang from 1.25.10-alpine3.22 to 1.26.3-alpine3.22.\n\n---\nupdated-dependencies:\n- dependency-name: golang\n  dependency-version: 1.26.3-alpine3.22\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T16:30:09Z",
          "tree_id": "a144f7563c87211f022d25644ac07add430d4704",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/1828f400defa3f89d35f96c2d3fdef2041795a6b"
        },
        "date": 1778689852141,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8952,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "135463 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8952,
            "unit": "ns/op",
            "extra": "135463 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "135463 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "135463 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "24b9b031c64ce0facd8e09f7731a1f6e5f1371f9",
          "message": "Bump alpine from 3.19 to 3.23\n\nBumps alpine from 3.19 to 3.23.\n\n---\nupdated-dependencies:\n- dependency-name: alpine\n  dependency-version: '3.23'\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T16:30:03Z",
          "tree_id": "f7df85cda28ec4cc50358b331f40bcacbf9560e6",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/24b9b031c64ce0facd8e09f7731a1f6e5f1371f9"
        },
        "date": 1778689853111,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9513,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "123412 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9513,
            "unit": "ns/op",
            "extra": "123412 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "123412 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "123412 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "73905bd8804ad1de85975dc383f04b47df88fe7b",
          "message": "Bump golangci/golangci-lint-action from 8 to 9 in /.github/workflows\n\nBumps [golangci/golangci-lint-action](https://github.com/golangci/golangci-lint-action) from 8 to 9.\n- [Release notes](https://github.com/golangci/golangci-lint-action/releases)\n- [Commits](https://github.com/golangci/golangci-lint-action/compare/v8...v9)\n\n---\nupdated-dependencies:\n- dependency-name: golangci/golangci-lint-action\n  dependency-version: '9'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T16:29:57Z",
          "tree_id": "b7b196e8c424bd3bafd30809d65cdf8c5169e6e3",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/73905bd8804ad1de85975dc383f04b47df88fe7b"
        },
        "date": 1778689855694,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9706,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124063 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9706,
            "unit": "ns/op",
            "extra": "124063 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124063 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124063 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "2b268ccf4d2fc61aa7279694262868e3795f8594",
          "message": "Bump actions/download-artifact from 6 to 8 in /.github/workflows (#62)\n\nBumps [actions/download-artifact](https://github.com/actions/download-artifact) from 6 to 8.\n- [Release notes](https://github.com/actions/download-artifact/releases)\n- [Commits](https://github.com/actions/download-artifact/compare/v6...v8)\n\n---\nupdated-dependencies:\n- dependency-name: actions/download-artifact\n  dependency-version: '8'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-05-13T12:30:27-04:00",
          "tree_id": "c60b8ac8170c7f2149ae894aba3cb0d883a75bfa",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/2b268ccf4d2fc61aa7279694262868e3795f8594"
        },
        "date": 1778689887504,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9451,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126492 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9451,
            "unit": "ns/op",
            "extra": "126492 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126492 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126492 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "268ad038050166cfd60a7950df6c43d18b3d7185",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.31.15 to 1.32.17\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.31.15 to 1.32.17.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.31.15...config/v1.32.17)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.17\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T16:31:24Z",
          "tree_id": "044a85277f296697963b263437cf87a35117de50",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/268ad038050166cfd60a7950df6c43d18b3d7185"
        },
        "date": 1778689929752,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5704,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "209793 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5704,
            "unit": "ns/op",
            "extra": "209793 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "209793 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "209793 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "ec131f942e56755218571aaf96b1355702e84bb5",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.97.3 to 1.101.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.97.3 to 1.101.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.97.3...service/s3/v1.101.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.101.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T16:32:38Z",
          "tree_id": "94393cfb47e3b7421b1290a6fc4700581de12ef6",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/ec131f942e56755218571aaf96b1355702e84bb5"
        },
        "date": 1778689999508,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11506,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "103452 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11506,
            "unit": "ns/op",
            "extra": "103452 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "103452 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "103452 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "df76122c1598dd8d34176101923afa086ab0992d",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.41.5 to 1.41.7\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.41.5 to 1.41.7.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.41.5...v1.41.7)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.41.7\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T16:33:50Z",
          "tree_id": "58ab444c9b02e86f124c3809f04e135524fed132",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/df76122c1598dd8d34176101923afa086ab0992d"
        },
        "date": 1778690074461,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9547,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125575 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9547,
            "unit": "ns/op",
            "extra": "125575 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125575 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125575 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "20bcbce3ef0eac4614249b66fe295d41d7c064b9",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.38.9 to 1.42.1\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.38.9 to 1.42.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/sts/v1.38.9...service/s3/v1.42.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.42.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T16:35:03Z",
          "tree_id": "611943531c05507bdba402023722879afc25e8e4",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/20bcbce3ef0eac4614249b66fe295d41d7c064b9"
        },
        "date": 1778690145310,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11636,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "105240 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11636,
            "unit": "ns/op",
            "extra": "105240 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "105240 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "105240 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "99b6544837b9a8e711a3f54f6250fb6a4c51a6fe",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.38.9 to 1.42.1 (#73)\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.38.9 to 1.42.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/sts/v1.38.9...service/s3/v1.42.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.42.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-05-13T15:30:49-04:00",
          "tree_id": "c6724bf8339762cecccdef5faa1f844333f45e5f",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/99b6544837b9a8e711a3f54f6250fb6a4c51a6fe"
        },
        "date": 1778700688374,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11747,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "104710 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11747,
            "unit": "ns/op",
            "extra": "104710 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "104710 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "104710 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c6e41a70d1d25b14c4b0995c51e4576f293d7d62",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.31.15 to 1.32.17\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.31.15 to 1.32.17.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.31.15...config/v1.32.17)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.17\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T19:33:23Z",
          "tree_id": "914fbc52939a74ec20834c68ae04e881c98c594c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/c6e41a70d1d25b14c4b0995c51e4576f293d7d62"
        },
        "date": 1778700836544,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8900,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "135566 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8900,
            "unit": "ns/op",
            "extra": "135566 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "135566 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "135566 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "27e4759d64cf8e391eee976cbb0ecb5608b2bd75",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.97.3 to 1.101.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.97.3 to 1.101.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.97.3...service/s3/v1.101.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.101.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T19:33:45Z",
          "tree_id": "ed1440ddf23da03fa8af5072c06ba0d477e70d20",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/27e4759d64cf8e391eee976cbb0ecb5608b2bd75"
        },
        "date": 1778700870704,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11537,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "102945 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11537,
            "unit": "ns/op",
            "extra": "102945 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "102945 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "102945 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "e0c4267de2148253a42752dec969e925bfeb879c",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.97.3 to 1.101.0 (#71)\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.97.3 to 1.101.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.97.3...service/s3/v1.101.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.101.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-05-13T15:38:18-04:00",
          "tree_id": "ed1440ddf23da03fa8af5072c06ba0d477e70d20",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/e0c4267de2148253a42752dec969e925bfeb879c"
        },
        "date": 1778701141213,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9293,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127064 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9293,
            "unit": "ns/op",
            "extra": "127064 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127064 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127064 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a441ad9d5be567d9580c437add7554fca11727a5",
          "message": "Bump golang from 1.25.10-alpine3.22 to 1.26.3-alpine3.22 (#69)\n\nBumps golang from 1.25.10-alpine3.22 to 1.26.3-alpine3.22.\n\n---\nupdated-dependencies:\n- dependency-name: golang\n  dependency-version: 1.26.3-alpine3.22\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-05-13T15:38:37-04:00",
          "tree_id": "d89579ad0764f49526831068c1824011450fe60f",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/a441ad9d5be567d9580c437add7554fca11727a5"
        },
        "date": 1778701158140,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9719,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "123927 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9719,
            "unit": "ns/op",
            "extra": "123927 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "123927 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "123927 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c28d25ee1b65810d6f7b3074b6f4670f9c7085d2",
          "message": "Bump alpine from 3.19 to 3.23\n\nBumps alpine from 3.19 to 3.23.\n\n---\nupdated-dependencies:\n- dependency-name: alpine\n  dependency-version: '3.23'\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T19:40:05Z",
          "tree_id": "c0e0fc91caa24db720063f1f0e0396c69206be61",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/c28d25ee1b65810d6f7b3074b6f4670f9c7085d2"
        },
        "date": 1778701253355,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9455,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127795 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9455,
            "unit": "ns/op",
            "extra": "127795 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127795 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127795 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "09f9b1ca9042d72b9616008a959c231239bd330a",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.31.15 to 1.32.17\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.31.15 to 1.32.17.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.31.15...config/v1.32.17)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.17\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-13T19:40:51Z",
          "tree_id": "9701d85bf554931088700f8a88df9f2f6350aa73",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/09f9b1ca9042d72b9616008a959c231239bd330a"
        },
        "date": 1778701296170,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11444,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "107253 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11444,
            "unit": "ns/op",
            "extra": "107253 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "107253 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "107253 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8ba57a9ded5971a73402acbc4fed227f82037ab8",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.31.15 to 1.32.17 (#70)\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.31.15 to 1.32.17.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.31.15...config/v1.32.17)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.17\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-05-13T15:41:14-04:00",
          "tree_id": "9701d85bf554931088700f8a88df9f2f6350aa73",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/8ba57a9ded5971a73402acbc4fed227f82037ab8"
        },
        "date": 1778701318753,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11401,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "105022 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11401,
            "unit": "ns/op",
            "extra": "105022 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "105022 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "105022 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "64e9204b21d7fc73f3e19150d5a4ce1b38c2c659",
          "message": "Bump alpine from 3.19 to 3.23 (#68)\n\nBumps alpine from 3.19 to 3.23.\n\n---\nupdated-dependencies:\n- dependency-name: alpine\n  dependency-version: '3.23'\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-05-13T15:41:54-04:00",
          "tree_id": "e1067e5b38a76bb3be259bdad767e77f9d7cab1f",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/64e9204b21d7fc73f3e19150d5a4ce1b38c2c659"
        },
        "date": 1778701364021,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9331,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "128156 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9331,
            "unit": "ns/op",
            "extra": "128156 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "128156 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "128156 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7df022f45df075b0c480ece0247849fc16449474",
          "message": "Bump codecov/codecov-action from 4 to 6 in /.github/workflows (#67)\n\nBumps [codecov/codecov-action](https://github.com/codecov/codecov-action) from 4 to 6.\n- [Release notes](https://github.com/codecov/codecov-action/releases)\n- [Changelog](https://github.com/codecov/codecov-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/codecov/codecov-action/compare/v4...v6)\n\n---\nupdated-dependencies:\n- dependency-name: codecov/codecov-action\n  dependency-version: '6'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-05-13T15:42:34-04:00",
          "tree_id": "ab39665885e606ab29458a0b95a5d9f62c0cfbf1",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/7df022f45df075b0c480ece0247849fc16449474"
        },
        "date": 1778701399353,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9388,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126168 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9388,
            "unit": "ns/op",
            "extra": "126168 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126168 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126168 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "68e98d54cf8ccc1365a9df87603be29f65561998",
          "message": "Bump golangci/golangci-lint-action from 8 to 9 in /.github/workflows (#66)\n\nBumps [golangci/golangci-lint-action](https://github.com/golangci/golangci-lint-action) from 8 to 9.\n- [Release notes](https://github.com/golangci/golangci-lint-action/releases)\n- [Commits](https://github.com/golangci/golangci-lint-action/compare/v8...v9)\n\n---\nupdated-dependencies:\n- dependency-name: golangci/golangci-lint-action\n  dependency-version: '9'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-05-13T15:43:17-04:00",
          "tree_id": "aba663afa311595a2005d58cde50df62c49893b9",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/68e98d54cf8ccc1365a9df87603be29f65561998"
        },
        "date": 1778701444908,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9258,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125689 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9258,
            "unit": "ns/op",
            "extra": "125689 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125689 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125689 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "d92e47b580ea9547c856af6d6ec11b32e7027ec9",
          "message": "Bump actions/checkout from 5 to 6 in /.github/workflows (#65)\n\nBumps [actions/checkout](https://github.com/actions/checkout) from 5 to 6.\n- [Release notes](https://github.com/actions/checkout/releases)\n- [Changelog](https://github.com/actions/checkout/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/actions/checkout/compare/v5...v6)\n\n---\nupdated-dependencies:\n- dependency-name: actions/checkout\n  dependency-version: '6'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-05-13T15:43:48-04:00",
          "tree_id": "b875130c303d564abcb822287e19d4352191399a",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/d92e47b580ea9547c856af6d6ec11b32e7027ec9"
        },
        "date": 1778701476696,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9404,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "128150 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9404,
            "unit": "ns/op",
            "extra": "128150 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "128150 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "128150 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "118f69e73486bb7bf4fb5ce20d2b9d136ed3b823",
          "message": "Bump actions/upload-artifact from 5 to 7 in /.github/workflows (#61)\n\nBumps [actions/upload-artifact](https://github.com/actions/upload-artifact) from 5 to 7.\n- [Release notes](https://github.com/actions/upload-artifact/releases)\n- [Commits](https://github.com/actions/upload-artifact/compare/v5...v7)\n\n---\nupdated-dependencies:\n- dependency-name: actions/upload-artifact\n  dependency-version: '7'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-05-13T15:44:32-04:00",
          "tree_id": "674e43f7c9fe584394599380a5e24ae224906c1d",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/118f69e73486bb7bf4fb5ce20d2b9d136ed3b823"
        },
        "date": 1778701513497,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11510,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "101762 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11510,
            "unit": "ns/op",
            "extra": "101762 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "101762 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "101762 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "f4dc6f616a2e24f30d632006bc53b21fb1cd2bd2",
          "message": "fix(test): E2E\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T16:01:11-04:00",
          "tree_id": "9156db0c7ded8e75b484fe4bd28c8950b6685f42",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/f4dc6f616a2e24f30d632006bc53b21fb1cd2bd2"
        },
        "date": 1778702521909,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9348,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127765 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9348,
            "unit": "ns/op",
            "extra": "127765 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127765 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127765 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "10f76361960f877898b3d087f683e82ec5d66430",
          "message": "fix(test): E2E (#74)\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-05-13T16:08:06-04:00",
          "tree_id": "9156db0c7ded8e75b484fe4bd28c8950b6685f42",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/10f76361960f877898b3d087f683e82ec5d66430"
        },
        "date": 1778702946377,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9753,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127280 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9753,
            "unit": "ns/op",
            "extra": "127280 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127280 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127280 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "36394d7b1130d1a86fc8defb08d07ec313f624d5",
          "message": "Bump github/codeql-action from 3 to 4 in /.github/workflows\n\nBumps [github/codeql-action](https://github.com/github/codeql-action) from 3 to 4.\n- [Release notes](https://github.com/github/codeql-action/releases)\n- [Changelog](https://github.com/github/codeql-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/github/codeql-action/compare/v3...v4)\n\n---\nupdated-dependencies:\n- dependency-name: github/codeql-action\n  dependency-version: '4'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-18T20:17:59Z",
          "tree_id": "4dbdb74bc23883f6007dd6914f79a21cc64eaca6",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/36394d7b1130d1a86fc8defb08d07ec313f624d5"
        },
        "date": 1779135518778,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11619,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "106059 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11619,
            "unit": "ns/op",
            "extra": "106059 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "106059 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "106059 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a6a0958f4166b8174e65aa7c13698a7080a0531b",
          "message": "Bump actions/setup-go from 5 to 6 in /.github/workflows\n\nBumps [actions/setup-go](https://github.com/actions/setup-go) from 5 to 6.\n- [Release notes](https://github.com/actions/setup-go/releases)\n- [Commits](https://github.com/actions/setup-go/compare/v5...v6)\n\n---\nupdated-dependencies:\n- dependency-name: actions/setup-go\n  dependency-version: '6'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-18T20:18:03Z",
          "tree_id": "c5682de0124b95ca16e4b583535ae707c910456d",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/a6a0958f4166b8174e65aa7c13698a7080a0531b"
        },
        "date": 1779135521459,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5642,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "202618 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5642,
            "unit": "ns/op",
            "extra": "202618 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "202618 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "202618 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "71d8b5f5f6b14b852a731d429104d5801b12bc41",
          "message": "Bump docker/setup-buildx-action from 3 to 4 in /.github/workflows\n\nBumps [docker/setup-buildx-action](https://github.com/docker/setup-buildx-action) from 3 to 4.\n- [Release notes](https://github.com/docker/setup-buildx-action/releases)\n- [Commits](https://github.com/docker/setup-buildx-action/compare/v3...v4)\n\n---\nupdated-dependencies:\n- dependency-name: docker/setup-buildx-action\n  dependency-version: '4'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-18T20:18:13Z",
          "tree_id": "2cbeb9d26ce4fab6383c1e151ea0e52768076c86",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/71d8b5f5f6b14b852a731d429104d5801b12bc41"
        },
        "date": 1779135525830,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8937,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "139119 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8937,
            "unit": "ns/op",
            "extra": "139119 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "139119 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "139119 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7c7ff75a77dc805475a46a8878d4cfeb0a908b5f",
          "message": "Bump actions/upload-artifact from 4 to 7 in /.github/workflows\n\nBumps [actions/upload-artifact](https://github.com/actions/upload-artifact) from 4 to 7.\n- [Release notes](https://github.com/actions/upload-artifact/releases)\n- [Commits](https://github.com/actions/upload-artifact/compare/v4...v7)\n\n---\nupdated-dependencies:\n- dependency-name: actions/upload-artifact\n  dependency-version: '7'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-18T20:18:10Z",
          "tree_id": "490969197e20e08347afe938f8d011262d987181",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/7c7ff75a77dc805475a46a8878d4cfeb0a908b5f"
        },
        "date": 1779135530938,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11762,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "100768 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11762,
            "unit": "ns/op",
            "extra": "100768 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "100768 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "100768 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "af101d35acc094da7d9cea613f6101c50af034bf",
          "message": "Bump docker/build-push-action from 5 to 7 in /.github/workflows\n\nBumps [docker/build-push-action](https://github.com/docker/build-push-action) from 5 to 7.\n- [Release notes](https://github.com/docker/build-push-action/releases)\n- [Commits](https://github.com/docker/build-push-action/compare/v5...v7)\n\n---\nupdated-dependencies:\n- dependency-name: docker/build-push-action\n  dependency-version: '7'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-18T20:18:16Z",
          "tree_id": "e1426fe157302813315f42691f749ef7349f4439",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/af101d35acc094da7d9cea613f6101c50af034bf"
        },
        "date": 1779135539102,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9329,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "129897 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9329,
            "unit": "ns/op",
            "extra": "129897 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "129897 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "129897 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c7e6f2956a19fd1390770320c9754fa1415b172f",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.32.18\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.32.18.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.32.18)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.18\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-05-25T16:58:52Z",
          "tree_id": "36b45b7edc0484246f7328eccf617461b05fa42e",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/c7e6f2956a19fd1390770320c9754fa1415b172f"
        },
        "date": 1779728369793,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9499,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125748 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9499,
            "unit": "ns/op",
            "extra": "125748 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125748 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125748 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "89a59d2e24f1871305d97ee9cd6c0720326de598",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.32.20\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.32.20.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.32.20)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.20\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-02T08:38:04Z",
          "tree_id": "480517356c5c6cc299e8fb084bd2c3ca2d7e0c6d",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/89a59d2e24f1871305d97ee9cd6c0720326de598"
        },
        "date": 1780389525639,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9538,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125232 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9538,
            "unit": "ns/op",
            "extra": "125232 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125232 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125232 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "178db1accdc3327bae48fff5f650e40269dbfbf4",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.41.7 to 1.41.9\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.41.7 to 1.41.9.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.41.7...v1.41.9)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.41.9\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-02T08:39:20Z",
          "tree_id": "135c90d199655eb3469b241eda7ec174ac9e3659",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/178db1accdc3327bae48fff5f650e40269dbfbf4"
        },
        "date": 1780389599929,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9649,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125275 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9649,
            "unit": "ns/op",
            "extra": "125275 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125275 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125275 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "1277ca1faa4b17d6f398a3b4332046dd487a3695",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.42.1 to 1.42.3\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.42.1 to 1.42.3.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.42.1...service/amp/v1.42.3)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.42.3\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-02T08:40:37Z",
          "tree_id": "b0211791de8aabec90b131be0b55a6dbac6073e3",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/1277ca1faa4b17d6f398a3b4332046dd487a3695"
        },
        "date": 1780389678005,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5726,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "195022 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5726,
            "unit": "ns/op",
            "extra": "195022 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "195022 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "195022 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "9b5ca40f93cc88f2c851716ce1e335e5ec8f5d47",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.101.0 to 1.102.2\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.101.0 to 1.102.2.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.101.0...service/s3/v1.102.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.102.2\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-02T08:41:54Z",
          "tree_id": "50b8e71d488583f26bce68645f54607059058792",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/9b5ca40f93cc88f2c851716ce1e335e5ec8f5d47"
        },
        "date": 1780389748607,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8822,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "133923 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8822,
            "unit": "ns/op",
            "extra": "133923 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "133923 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "133923 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "1c0d797f2c4f88ae6ce9e3d7a3376c18ebbf4370",
          "message": "Bump golang from 1.26.3-alpine3.22 to 1.26.4-alpine3.22\n\nBumps golang from 1.26.3-alpine3.22 to 1.26.4-alpine3.22.\n\n---\nupdated-dependencies:\n- dependency-name: golang\n  dependency-version: 1.26.4-alpine3.22\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-08T11:04:28Z",
          "tree_id": "5abc500df3ea1e9349bca35f0001608ca480e0c5",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/1c0d797f2c4f88ae6ce9e3d7a3376c18ebbf4370"
        },
        "date": 1780916711863,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9578,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "122971 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9578,
            "unit": "ns/op",
            "extra": "122971 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "122971 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "122971 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "e8ee46a7d865922b78413fda107e6c19f188a3ce",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.101.0 to 1.103.2\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.101.0 to 1.103.2.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.101.0...service/s3/v1.103.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.103.2\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-08T11:08:58Z",
          "tree_id": "8bd265fb0e6ca28221e5f073a6e280192600fd5e",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/e8ee46a7d865922b78413fda107e6c19f188a3ce"
        },
        "date": 1780916976055,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5475,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "217108 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5475,
            "unit": "ns/op",
            "extra": "217108 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "217108 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "217108 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "6573a56f3e5e20d3c54dbdf85acadeb4c63ea4a7",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.41.7 to 1.41.12\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.41.7 to 1.41.12.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.41.7...v1.41.12)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.41.12\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-08T11:09:58Z",
          "tree_id": "7122509d7e63f30daf97439a594cf450e96458ec",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/6573a56f3e5e20d3c54dbdf85acadeb4c63ea4a7"
        },
        "date": 1780917035566,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9541,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125536 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9541,
            "unit": "ns/op",
            "extra": "125536 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125536 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125536 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a0f9bbdfd7d29bbf1b66ac079937e0c27651745d",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.32.23\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.32.23.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.32.23)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.23\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-08T11:10:58Z",
          "tree_id": "2129af866d01e3602af93abf6259c459bef914c6",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/a0f9bbdfd7d29bbf1b66ac079937e0c27651745d"
        },
        "date": 1780917098555,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9410,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "129032 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9410,
            "unit": "ns/op",
            "extra": "129032 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "129032 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "129032 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "d0714a479e72da17dd2f4150dd4bf57c17bca21b",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.42.1 to 1.43.2\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.42.1 to 1.43.2.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.42.1...service/amp/v1.43.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.43.2\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-08T11:12:00Z",
          "tree_id": "86625612249c48d06d82bb75e2ef5cdd5bda0d4a",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/d0714a479e72da17dd2f4150dd4bf57c17bca21b"
        },
        "date": 1780917160550,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11310,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "102204 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11310,
            "unit": "ns/op",
            "extra": "102204 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "102204 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "102204 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "9652923fbe808e265ae6f2652695f4ef3d424121",
          "message": "Bump alpine from 3.23 to 3.24\n\nBumps alpine from 3.23 to 3.24.\n\n---\nupdated-dependencies:\n- dependency-name: alpine\n  dependency-version: '3.24'\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-15T11:06:19Z",
          "tree_id": "495b7237cbf61421936147f485394771b9795aa3",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/9652923fbe808e265ae6f2652695f4ef3d424121"
        },
        "date": 1781521625203,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9207,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126691 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9207,
            "unit": "ns/op",
            "extra": "126691 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126691 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126691 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "f2bbac7131d065e8460eddd373293f1a9eb793b7",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.32.25\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.32.25.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.32.25)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.25\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-15T11:10:30Z",
          "tree_id": "890eeceed8fdd25a5728187c3f289214d13d6ab3",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/f2bbac7131d065e8460eddd373293f1a9eb793b7"
        },
        "date": 1781521877797,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9192,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "130602 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9192,
            "unit": "ns/op",
            "extra": "130602 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "130602 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "130602 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "3d1a958187e05055c6cc461542b97fbc4c88d27c",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.42.1 to 1.43.3\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.42.1 to 1.43.3.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.42.1...service/amp/v1.43.3)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.43.3\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-15T11:11:52Z",
          "tree_id": "5ee52840619b9c34389519f8aced88a810b6c3ee",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/3d1a958187e05055c6cc461542b97fbc4c88d27c"
        },
        "date": 1781521954665,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5572,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "211840 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5572,
            "unit": "ns/op",
            "extra": "211840 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "211840 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "211840 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c3e7f6f197b7b4ddf08729f6bffd66abf6e56467",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.41.7 to 1.42.0\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.41.7 to 1.42.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.41.7...v1.42.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.42.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-15T11:13:12Z",
          "tree_id": "38c17fd7097de8da9eae09ab3f547b97a8f61759",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/c3e7f6f197b7b4ddf08729f6bffd66abf6e56467"
        },
        "date": 1781522032156,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5515,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "214480 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5515,
            "unit": "ns/op",
            "extra": "214480 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "214480 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "214480 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "fe5df6c72f657d0fd3faa8b73984298ba81b021b",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.101.0 to 1.103.3\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.101.0 to 1.103.3.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.101.0...service/s3/v1.103.3)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.103.3\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-15T11:14:32Z",
          "tree_id": "389937a852633fc9c1c041bce7f86d4c771a0357",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/fe5df6c72f657d0fd3faa8b73984298ba81b021b"
        },
        "date": 1781522117529,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11688,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "98936 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11688,
            "unit": "ns/op",
            "extra": "98936 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "98936 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "98936 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a12e7ccc51bf11b3e5b542ba576fce8739879a84",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.101.0 to 1.104.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.101.0 to 1.104.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.101.0...service/s3/v1.104.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.104.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-06-22T11:09:28Z",
          "tree_id": "6e95ab90bc554f0b62be5ab21cb44fba5a8e6771",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/a12e7ccc51bf11b3e5b542ba576fce8739879a84"
        },
        "date": 1782126609211,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9189,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "129232 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9189,
            "unit": "ns/op",
            "extra": "129232 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "129232 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "129232 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b0199cc77b6ac1af79670d3d811f41f734b33dbf",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.32.27\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.32.27.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.32.27)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.27\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-06T11:09:54Z",
          "tree_id": "dc36a9d33af8944626c346338d80b20445347331",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/b0199cc77b6ac1af79670d3d811f41f734b33dbf"
        },
        "date": 1783336231783,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 6871,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "170648 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 6871,
            "unit": "ns/op",
            "extra": "170648 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "170648 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "170648 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "3e85cedae3e58bf34920aa5758df0123a9549d4a",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.42.1 to 1.43.5\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.42.1 to 1.43.5.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.42.1...service/sts/v1.43.5)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.43.5\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-06T11:11:16Z",
          "tree_id": "81ed452a7f093380cc96dff19c4d13c20a468f7e",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/3e85cedae3e58bf34920aa5758df0123a9549d4a"
        },
        "date": 1783336322571,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9474,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126799 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9474,
            "unit": "ns/op",
            "extra": "126799 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126799 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126799 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8e8be8c6edcd456a55169bf747ece756ff108fe9",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.41.7 to 1.42.1\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.41.7 to 1.42.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.41.7...v1.42.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.42.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-06T11:12:40Z",
          "tree_id": "1b7fbeda9f23aba7f2d49dbc8a3a702bd23c0f90",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/8e8be8c6edcd456a55169bf747ece756ff108fe9"
        },
        "date": 1783336405210,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9426,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125923 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9426,
            "unit": "ns/op",
            "extra": "125923 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125923 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125923 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "e139e386abd0d1efdcb026e10dbf9cc100c35161",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.101.0 to 1.104.2\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.101.0 to 1.104.2.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.101.0...service/s3/v1.104.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.104.2\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-06T11:14:05Z",
          "tree_id": "09b38bb6f63dcf3e808248013d7ab812a3549a76",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/e139e386abd0d1efdcb026e10dbf9cc100c35161"
        },
        "date": 1783336486222,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9208,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "129333 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9208,
            "unit": "ns/op",
            "extra": "129333 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "129333 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "129333 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "ff916593ae5d5f43e74bb2b31885eb691da93288",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.32.29\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.32.29.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.32.29)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.29\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-13T11:10:04Z",
          "tree_id": "392379398786354b221e5a53b49bec36b486ffe5",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/ff916593ae5d5f43e74bb2b31885eb691da93288"
        },
        "date": 1783941048333,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9398,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126583 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9398,
            "unit": "ns/op",
            "extra": "126583 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126583 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126583 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "bf8e0d0e4ce7f68bfaf9510f7021ff2df931e402",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.42.1 to 1.44.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.42.1 to 1.44.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.42.1...service/s3/v1.44.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.44.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-13T11:11:08Z",
          "tree_id": "b2bac0175180b7eda7e0f3d371e9f51c48607140",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/bf8e0d0e4ce7f68bfaf9510f7021ff2df931e402"
        },
        "date": 1783941109494,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5552,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "214099 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5552,
            "unit": "ns/op",
            "extra": "214099 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "214099 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "214099 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "e07bf9f91f836003eef3fa611e10c1241939b5bf",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.101.0 to 1.105.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.101.0 to 1.105.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.101.0...service/s3/v1.105.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.105.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-13T11:12:10Z",
          "tree_id": "d12f54e955f4077bc0a61d1677b4d2c923c6fccb",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/e07bf9f91f836003eef3fa611e10c1241939b5bf"
        },
        "date": 1783941170265,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11532,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "102222 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11532,
            "unit": "ns/op",
            "extra": "102222 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "102222 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "102222 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "3f0a7e1e8a3af317b4b403dfc4cbf53c4f98e44d",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.101.0 to 1.105.2\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.101.0 to 1.105.2.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.101.0...service/s3/v1.105.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.105.2\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-20T11:10:16Z",
          "tree_id": "d9a91154b38ee16ef06e4d030c7b21a20ac249b4",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/3f0a7e1e8a3af317b4b403dfc4cbf53c4f98e44d"
        },
        "date": 1784545852949,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 4621,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "258446 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 4621,
            "unit": "ns/op",
            "extra": "258446 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "258446 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "258446 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a9758af6ae69efc8a4f9b6893e866f4139120e16",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.42.1 to 1.44.1\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.42.1 to 1.44.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.42.1...service/iot/v1.44.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.44.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-20T11:11:41Z",
          "tree_id": "faa0d3b773bb564c6cf36779ea1a22461dc027cd",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/a9758af6ae69efc8a4f9b6893e866f4139120e16"
        },
        "date": 1784545940890,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5393,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "219567 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5393,
            "unit": "ns/op",
            "extra": "219567 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "219567 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "219567 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7e0ca615a22eb9d77719d74723a0ac597dfef2cd",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.32.30\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.32.30.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.32.30)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.30\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-20T11:13:08Z",
          "tree_id": "1dd51f99c6641036b7af736fe39e4f649011b6f3",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/7e0ca615a22eb9d77719d74723a0ac597dfef2cd"
        },
        "date": 1784546026328,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8935,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "135399 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8935,
            "unit": "ns/op",
            "extra": "135399 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "135399 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "135399 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "0529aab1412ca5bb1f7ef7f017dcbfa5348bfd41",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.41.7 to 1.43.0\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.41.7 to 1.43.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.41.7...v1.43.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.43.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-27T11:08:56Z",
          "tree_id": "8ae4dbebc4746bcacaff5506dd6757f1c4a1f7a6",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/0529aab1412ca5bb1f7ef7f017dcbfa5348bfd41"
        },
        "date": 1785150581231,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9491,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125738 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9491,
            "unit": "ns/op",
            "extra": "125738 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125738 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125738 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "ba95d1c5a85ae6cbc0490cf2376962428099acd7",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.101.0 to 1.106.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.101.0 to 1.106.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.101.0...service/s3/v1.106.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.106.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-27T11:10:17Z",
          "tree_id": "0f52be0efe94c422b8faf3d45a86710c4a9af4a4",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/ba95d1c5a85ae6cbc0490cf2376962428099acd7"
        },
        "date": 1785150663102,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9422,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125349 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9422,
            "unit": "ns/op",
            "extra": "125349 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125349 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125349 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "676aec721398a910e2b79e8193ca62c68fe093d4",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.42.1 to 1.45.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.42.1 to 1.45.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.42.1...service/s3/v1.45.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.45.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-27T11:11:36Z",
          "tree_id": "30660a430d7a3b0917d801e7dfd8abdb0ff395e9",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/676aec721398a910e2b79e8193ca62c68fe093d4"
        },
        "date": 1785150737385,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9347,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126604 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9347,
            "unit": "ns/op",
            "extra": "126604 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126604 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126604 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c7c666118315c67ddc0b82672495bc35e804583a",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.32.31\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.32.31.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.32.31)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.31\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-07-27T11:12:56Z",
          "tree_id": "c26dd1dbfa76ee19da63439270184484145dc79c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/c7c666118315c67ddc0b82672495bc35e804583a"
        },
        "date": 1785150819145,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9270,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126078 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9270,
            "unit": "ns/op",
            "extra": "126078 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126078 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126078 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "fe7c921a262e5733935e2cb8b1080489a85654df",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.101.0 to 1.106.2\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.101.0 to 1.106.2.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.101.0...service/s3/v1.106.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.106.2\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-08-03T11:08:34Z",
          "tree_id": "2a0828d3afc617e173d4b2397832545555787d2f",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/fe7c921a262e5733935e2cb8b1080489a85654df"
        },
        "date": 1785755355063,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11555,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "103915 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11555,
            "unit": "ns/op",
            "extra": "103915 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "103915 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "103915 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "ea32050b178eb6c1267db01be12f6210761b643c",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.32.33\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.32.33.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.32.33)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.33\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-08-03T11:09:52Z",
          "tree_id": "5d08d4fb34aa278428a379483fce43e0186445b1",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/ea32050b178eb6c1267db01be12f6210761b643c"
        },
        "date": 1785755436452,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11621,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "105346 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11621,
            "unit": "ns/op",
            "extra": "105346 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "105346 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "105346 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "3795a4bac365d527b02dc2fbe64e80badbe0e1b0",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.41.7 to 1.43.2\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.41.7 to 1.43.2.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.41.7...v1.43.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.43.2\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-08-03T11:11:10Z",
          "tree_id": "2a22b0574434d54cf024fe60ecd98d7e82132943",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/3795a4bac365d527b02dc2fbe64e80badbe0e1b0"
        },
        "date": 1785755511434,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11673,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "104372 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11673,
            "unit": "ns/op",
            "extra": "104372 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "104372 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "104372 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "9480c98f1f340a8248c76caf17308367fa50d965",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.42.1 to 1.45.2\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.42.1 to 1.45.2.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.42.1...service/kms/v1.45.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.45.2\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-08-03T11:12:31Z",
          "tree_id": "b8e7629efe20b37a7daca72821fd23c3ef36f47d",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/9480c98f1f340a8248c76caf17308367fa50d965"
        },
        "date": 1785755592254,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9007,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "136933 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9007,
            "unit": "ns/op",
            "extra": "136933 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "136933 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "136933 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "09d2b2cc4bd3a29ef90628a59b442c9d45a65891",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.32.35\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.32.35.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.32.35)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.35\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-08-10T11:11:29Z",
          "tree_id": "0171ab26d6b6ceaadf9b6a191517ed32db7943bc",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/09d2b2cc4bd3a29ef90628a59b442c9d45a65891"
        },
        "date": 1786360330180,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11450,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "101224 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11450,
            "unit": "ns/op",
            "extra": "101224 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "101224 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "101224 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "005d8aa0ea0fbafdd0e750b7c330359acb042df7",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.41.7 to 1.43.4\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.41.7 to 1.43.4.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.41.7...v1.43.4)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.43.4\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-08-10T11:12:47Z",
          "tree_id": "f4a25960754638d6a450a22ac47d5ac79920bb1c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/005d8aa0ea0fbafdd0e750b7c330359acb042df7"
        },
        "date": 1786360406686,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11315,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "101078 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11315,
            "unit": "ns/op",
            "extra": "101078 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "101078 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "101078 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "4b46c932bebb85738456a77933607e06b94c20e9",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.42.1 to 1.45.4\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.42.1 to 1.45.4.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.42.1...service/sts/v1.45.4)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.45.4\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-08-10T11:14:06Z",
          "tree_id": "f944a66cd41bed29519faa9ae379c1fce35657c8",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/4b46c932bebb85738456a77933607e06b94c20e9"
        },
        "date": 1786360497545,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9618,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "122611 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9618,
            "unit": "ns/op",
            "extra": "122611 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "122611 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "122611 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "493156a1ab7e09def19b23fbbd82e3ed8cad9a7a",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.101.0 to 1.107.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.101.0 to 1.107.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.101.0...service/s3/v1.107.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.107.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-08-10T11:15:26Z",
          "tree_id": "0d0e9ea1eb039f9a912c6f3d40c307768b868c2c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/493156a1ab7e09def19b23fbbd82e3ed8cad9a7a"
        },
        "date": 1786360572707,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 4914,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "237573 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 4914,
            "unit": "ns/op",
            "extra": "237573 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "237573 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "237573 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "5b0dc36cf34412750c77e43ff25042f69054e439",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.101.0 to 1.107.0 (#117)\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.101.0 to 1.107.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.101.0...service/s3/v1.107.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.107.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-18T11:48:22-04:00",
          "tree_id": "0d0e9ea1eb039f9a912c6f3d40c307768b868c2c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/5b0dc36cf34412750c77e43ff25042f69054e439"
        },
        "date": 1789746546983,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9321,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "127699 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9321,
            "unit": "ns/op",
            "extra": "127699 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "127699 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "127699 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "3c927992f9c1edd47061704967a22ae3b0cfc62d",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.42.1 to 1.51.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.42.1 to 1.51.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.42.1...service/s3/v1.51.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.45.4\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-18T15:51:22Z",
          "tree_id": "71461266ef2aab1c3590abfefd86146ac8064111",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/3c927992f9c1edd47061704967a22ae3b0cfc62d"
        },
        "date": 1789746725577,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 7049,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "171187 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 7049,
            "unit": "ns/op",
            "extra": "171187 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "171187 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "171187 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "71b191055657897c3c8de6e9941ecf67a9773958",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.42.1 to 1.51.0 (#116)\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.42.1 to 1.51.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.42.1...service/s3/v1.51.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.45.4\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-18T11:52:53-04:00",
          "tree_id": "71461266ef2aab1c3590abfefd86146ac8064111",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/71b191055657897c3c8de6e9941ecf67a9773958"
        },
        "date": 1789746816014,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9671,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "128770 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9671,
            "unit": "ns/op",
            "extra": "128770 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "128770 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "128770 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "34857e13747b395d5346c06e0ca47f885740464d",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.33.5\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.33.5.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.33.5)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.35\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-18T15:57:18Z",
          "tree_id": "ea8e56be4407cb063cfe6f002019ef11977e0e64",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/34857e13747b395d5346c06e0ca47f885740464d"
        },
        "date": 1789747071835,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8817,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "133846 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8817,
            "unit": "ns/op",
            "extra": "133846 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "133846 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "133846 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "883b477a31b6818da2f4a1073cc52af9f3cfcae0",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.33.5 (#114)\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.33.5.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.33.5)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.35\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-18T11:57:30-04:00",
          "tree_id": "ea8e56be4407cb063cfe6f002019ef11977e0e64",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/883b477a31b6818da2f4a1073cc52af9f3cfcae0"
        },
        "date": 1789747091528,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8719,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "133645 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8719,
            "unit": "ns/op",
            "extra": "133645 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "133645 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "133645 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "883b477a31b6818da2f4a1073cc52af9f3cfcae0",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.32.17 to 1.33.5 (#114)\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.32.17 to 1.33.5.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.32.17...config/v1.33.5)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.32.35\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-18T11:57:30-04:00",
          "tree_id": "ea8e56be4407cb063cfe6f002019ef11977e0e64",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/883b477a31b6818da2f4a1073cc52af9f3cfcae0"
        },
        "date": 1789747125388,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11442,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "104010 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11442,
            "unit": "ns/op",
            "extra": "104010 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "104010 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "104010 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "f8cff79657eb931b9e8ca880ebecf3a951a06f09",
          "message": "Bump alpine from 3.23 to 3.24 (#90)\n\nBumps alpine from 3.23 to 3.24.\n\n---\nupdated-dependencies:\n- dependency-name: alpine\n  dependency-version: '3.24'\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-18T11:58:23-04:00",
          "tree_id": "ed37bea394b6eb21dc14bb35e9c24ad40c382ab4",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/f8cff79657eb931b9e8ca880ebecf3a951a06f09"
        },
        "date": 1789747152544,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 3764,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "319860 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 3764,
            "unit": "ns/op",
            "extra": "319860 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "319860 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "319860 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "f022ee4b077ec90967ba96bc9650c8234a541d05",
          "message": "Bump golang from 1.26.3-alpine3.22 to 1.26.4-alpine3.22 (#85)\n\nBumps golang from 1.26.3-alpine3.22 to 1.26.4-alpine3.22.\n\n---\nupdated-dependencies:\n- dependency-name: golang\n  dependency-version: 1.26.4-alpine3.22\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-18T11:59:09-04:00",
          "tree_id": "3c813632cf687de461a80f86ad6fc27c2b6cb336",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/f022ee4b077ec90967ba96bc9650c8234a541d05"
        },
        "date": 1789747194735,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9459,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "128114 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9459,
            "unit": "ns/op",
            "extra": "128114 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "128114 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "128114 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c091009c6271562e3584ccd9affe85bd8f4fad56",
          "message": "Bump docker/build-push-action from 5 to 7 in /.github/workflows (#79)\n\nBumps [docker/build-push-action](https://github.com/docker/build-push-action) from 5 to 7.\n- [Release notes](https://github.com/docker/build-push-action/releases)\n- [Commits](https://github.com/docker/build-push-action/compare/v5...v7)\n\n---\nupdated-dependencies:\n- dependency-name: docker/build-push-action\n  dependency-version: '7'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-18T12:00:16-04:00",
          "tree_id": "ad0f70e7e14a4392edb33d712141635588d98da5",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/c091009c6271562e3584ccd9affe85bd8f4fad56"
        },
        "date": 1789747258567,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5527,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "218079 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5527,
            "unit": "ns/op",
            "extra": "218079 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "218079 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "218079 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "4ca32e40341c7fb67ac41fdf35ad1d78af6a6bcf",
          "message": "Bump docker/setup-buildx-action from 3 to 4 in /.github/workflows (#78)\n\nBumps [docker/setup-buildx-action](https://github.com/docker/setup-buildx-action) from 3 to 4.\n- [Release notes](https://github.com/docker/setup-buildx-action/releases)\n- [Commits](https://github.com/docker/setup-buildx-action/compare/v3...v4)\n\n---\nupdated-dependencies:\n- dependency-name: docker/setup-buildx-action\n  dependency-version: '4'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-18T12:00:49-04:00",
          "tree_id": "6b31a2a0d32b2c3a17794b555ecfd8868d035785",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/4ca32e40341c7fb67ac41fdf35ad1d78af6a6bcf"
        },
        "date": 1789747293421,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5642,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "211825 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5642,
            "unit": "ns/op",
            "extra": "211825 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "211825 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "211825 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "851a420a457b7692b07dd0bad0a4c3dccd0c4377",
          "message": "Bump actions/upload-artifact from 4 to 7 in /.github/workflows (#77)\n\nBumps [actions/upload-artifact](https://github.com/actions/upload-artifact) from 4 to 7.\n- [Release notes](https://github.com/actions/upload-artifact/releases)\n- [Commits](https://github.com/actions/upload-artifact/compare/v4...v7)\n\n---\nupdated-dependencies:\n- dependency-name: actions/upload-artifact\n  dependency-version: '7'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-18T12:01:39-04:00",
          "tree_id": "be2942829fc4ff17641c3381d33c440c6ae8524c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/851a420a457b7692b07dd0bad0a4c3dccd0c4377"
        },
        "date": 1789747339290,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8819,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "135103 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8819,
            "unit": "ns/op",
            "extra": "135103 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "135103 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "135103 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "916c8da53b8ebdaf34dd57fa76f18d29307dbb59",
          "message": "Bump actions/setup-go from 5 to 6 in /.github/workflows (#76)\n\nBumps [actions/setup-go](https://github.com/actions/setup-go) from 5 to 6.\n- [Release notes](https://github.com/actions/setup-go/releases)\n- [Commits](https://github.com/actions/setup-go/compare/v5...v6)\n\n---\nupdated-dependencies:\n- dependency-name: actions/setup-go\n  dependency-version: '6'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-18T12:02:25-04:00",
          "tree_id": "a5f80c37238c4daacb0d05dad898c7b5e234c785",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/916c8da53b8ebdaf34dd57fa76f18d29307dbb59"
        },
        "date": 1789747388098,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5650,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "212104 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5650,
            "unit": "ns/op",
            "extra": "212104 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "212104 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "212104 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "5c83697efb28741fde4c4547cdfdc9fd3fef21a1",
          "message": "Bump github/codeql-action from 3 to 4 in /.github/workflows (#75)\n\nBumps [github/codeql-action](https://github.com/github/codeql-action) from 3 to 4.\n- [Release notes](https://github.com/github/codeql-action/releases)\n- [Changelog](https://github.com/github/codeql-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/github/codeql-action/compare/v3...v4)\n\n---\nupdated-dependencies:\n- dependency-name: github/codeql-action\n  dependency-version: '4'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-18T12:03:08-04:00",
          "tree_id": "0c38514cf32fac9a49e3c073d8d7e93c79e71b35",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/5c83697efb28741fde4c4547cdfdc9fd3fef21a1"
        },
        "date": 1789747432908,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9286,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "129438 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9286,
            "unit": "ns/op",
            "extra": "129438 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "129438 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "129438 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "5a5164c630d464c9c2b4bfe69e094e9704ade4be",
          "message": "fix(bugs): Multiple Fixes\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-19T01:21:33-04:00",
          "tree_id": "71856f1de6cac387bc561ec7a13d1e57872c948b",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/5a5164c630d464c9c2b4bfe69e094e9704ade4be"
        },
        "date": 1789795339261,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9281,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "124471 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9281,
            "unit": "ns/op",
            "extra": "124471 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "124471 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "124471 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a132e0351ee8aadb9b5ff5fcacaead571ffcc22c",
          "message": "fix(bugs): Multiple Fixes (#118)\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-19T01:24:56-04:00",
          "tree_id": "71856f1de6cac387bc561ec7a13d1e57872c948b",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/a132e0351ee8aadb9b5ff5fcacaead571ffcc22c"
        },
        "date": 1789795537064,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9234,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "128163 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9234,
            "unit": "ns/op",
            "extra": "128163 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "128163 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "128163 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a132e0351ee8aadb9b5ff5fcacaead571ffcc22c",
          "message": "fix(bugs): Multiple Fixes (#118)\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-19T01:24:56-04:00",
          "tree_id": "71856f1de6cac387bc561ec7a13d1e57872c948b",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/a132e0351ee8aadb9b5ff5fcacaead571ffcc22c"
        },
        "date": 1789846596383,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9188,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "130192 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9188,
            "unit": "ns/op",
            "extra": "130192 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "130192 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "130192 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "ef992040db6e296f17af7393adfff23c4a09bdcf",
          "message": "fix(github): Async SBOM\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-19T19:13:23-04:00",
          "tree_id": "165ffe8de05f67c7d81292b466e524340696f0ab",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/ef992040db6e296f17af7393adfff23c4a09bdcf"
        },
        "date": 1789859645378,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9344,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "129118 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9344,
            "unit": "ns/op",
            "extra": "129118 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "129118 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "129118 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b2e72e548dcad90d14b8a849a9675a3706f28949",
          "message": "fix(github): Async SBOM (#119)\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-19T19:17:12-04:00",
          "tree_id": "165ffe8de05f67c7d81292b466e524340696f0ab",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/b2e72e548dcad90d14b8a849a9675a3706f28949"
        },
        "date": 1789859873107,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9242,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "130458 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9242,
            "unit": "ns/op",
            "extra": "130458 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "130458 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "130458 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b2e72e548dcad90d14b8a849a9675a3706f28949",
          "message": "fix(github): Async SBOM (#119)\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-19T19:17:12-04:00",
          "tree_id": "165ffe8de05f67c7d81292b466e524340696f0ab",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/b2e72e548dcad90d14b8a849a9675a3706f28949"
        },
        "date": 1789859979546,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9191,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "128697 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9191,
            "unit": "ns/op",
            "extra": "128697 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "128697 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "128697 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "37790718c0bf103935ddc6e228e5a0996d25545b",
          "message": "Bump golang from 1.26.8-alpine3.24 to 1.27.1-alpine3.24\n\nBumps golang from 1.26.8-alpine3.24 to 1.27.1-alpine3.24.\n\n---\nupdated-dependencies:\n- dependency-name: golang\n  dependency-version: 1.27.1-alpine3.24\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-21T11:04:22Z",
          "tree_id": "9b8755ae9f972897f7c5dfb4287647b547430a4a",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/37790718c0bf103935ddc6e228e5a0996d25545b"
        },
        "date": 1789988698548,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 5431,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "219800 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 5431,
            "unit": "ns/op",
            "extra": "219800 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "219800 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "219800 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "2324e34401a0c2c67243be279e79610710c1969d",
          "message": "Bump hadolint/hadolint-action from 3.3.0 to 3.5.0 in /.github/workflows\n\nBumps [hadolint/hadolint-action](https://github.com/hadolint/hadolint-action) from 3.3.0 to 3.5.0.\n- [Release notes](https://github.com/hadolint/hadolint-action/releases)\n- [Commits](https://github.com/hadolint/hadolint-action/compare/v3.3.0...v3.5.0)\n\n---\nupdated-dependencies:\n- dependency-name: hadolint/hadolint-action\n  dependency-version: 3.5.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-21T11:04:27Z",
          "tree_id": "ac1a35383e8147e0624c8e3a264482c4ab484c5a",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/2324e34401a0c2c67243be279e79610710c1969d"
        },
        "date": 1789988706110,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11416,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "106058 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11416,
            "unit": "ns/op",
            "extra": "106058 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "106058 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "106058 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a5f21d916d7fab5ec8733eb23b65456219a42f8d",
          "message": "Bump actions/checkout from 6 to 7 in /.github/workflows\n\nBumps [actions/checkout](https://github.com/actions/checkout) from 6 to 7.\n- [Release notes](https://github.com/actions/checkout/releases)\n- [Changelog](https://github.com/actions/checkout/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/actions/checkout/compare/v6...v7)\n\n---\nupdated-dependencies:\n- dependency-name: actions/checkout\n  dependency-version: '7'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-21T11:04:42Z",
          "tree_id": "d1999f5217e43eee947c0561be030bae7783ed3f",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/a5f21d916d7fab5ec8733eb23b65456219a42f8d"
        },
        "date": 1789988723553,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9264,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "129327 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9264,
            "unit": "ns/op",
            "extra": "129327 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "129327 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "129327 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "5e056f31212e60886d70c3e297e63c28713f364f",
          "message": "Bump actions/setup-go from 6 to 7 in /.github/workflows\n\nBumps [actions/setup-go](https://github.com/actions/setup-go) from 6 to 7.\n- [Release notes](https://github.com/actions/setup-go/releases)\n- [Commits](https://github.com/actions/setup-go/compare/v6...v7)\n\n---\nupdated-dependencies:\n- dependency-name: actions/setup-go\n  dependency-version: '7'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-21T11:05:46Z",
          "tree_id": "d6f9fc056a25008ab8db1c7dd7bfb55e3907427b",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/5e056f31212e60886d70c3e297e63c28713f364f"
        },
        "date": 1789988783609,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9209,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "128078 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9209,
            "unit": "ns/op",
            "extra": "128078 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "128078 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "128078 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c72efcc1b39536c77f76a11ff3421a7a597d0db6",
          "message": "Bump codecov/codecov-action from 6 to 7 in /.github/workflows\n\nBumps [codecov/codecov-action](https://github.com/codecov/codecov-action) from 6 to 7.\n- [Release notes](https://github.com/codecov/codecov-action/releases)\n- [Changelog](https://github.com/codecov/codecov-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/codecov/codecov-action/compare/v6...v7)\n\n---\nupdated-dependencies:\n- dependency-name: codecov/codecov-action\n  dependency-version: '7'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-21T11:05:50Z",
          "tree_id": "d272ce1f1623214eb109667187e73daa3ca88415",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/c72efcc1b39536c77f76a11ff3421a7a597d0db6"
        },
        "date": 1789988786124,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11446,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "100788 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11446,
            "unit": "ns/op",
            "extra": "100788 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "100788 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "100788 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b36090bc9b4c2a198149aeaa6d9e5a4f487fbd61",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.107.0 to 1.113.1\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.107.0 to 1.113.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.107.0...service/s3/v1.113.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.113.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-21T11:07:37Z",
          "tree_id": "2e52df9ec9c60509bc0b52b9fbd87a21ff3cc2be",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/b36090bc9b4c2a198149aeaa6d9e5a4f487fbd61"
        },
        "date": 1789988897373,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11183,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "109580 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11183,
            "unit": "ns/op",
            "extra": "109580 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "109580 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "109580 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "14bde2068607de95e96ab0a468ca2530a7c28af5",
          "message": "Bump debian from 12-slim to 13-slim\n\nBumps debian from 12-slim to 13-slim.\n\n---\nupdated-dependencies:\n- dependency-name: debian\n  dependency-version: 13-slim\n  dependency-type: direct:production\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-28T11:05:19Z",
          "tree_id": "dee3c092ca738217504a36934da56a119cd2e7c4",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/14bde2068607de95e96ab0a468ca2530a7c28af5"
        },
        "date": 1790593561215,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9384,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "128299 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9384,
            "unit": "ns/op",
            "extra": "128299 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "128299 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "128299 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "db4b53d2c31b8e0ecf62ba20c014fed10481c42d",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.51.0 to 1.51.1\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.51.0 to 1.51.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.51.0...service/s3/v1.51.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.51.1\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-28T11:10:06Z",
          "tree_id": "af2efb36fc9a37425cd3cc95d20e33c425be181a",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/db4b53d2c31b8e0ecf62ba20c014fed10481c42d"
        },
        "date": 1790593851079,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9398,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "120571 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9398,
            "unit": "ns/op",
            "extra": "120571 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "120571 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "120571 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "0e686c3101fabfb84920af21866326630a41c9d2",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.107.0 to 1.113.4\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.107.0 to 1.113.4.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.107.0...service/s3/v1.113.4)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.113.4\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-28T11:11:37Z",
          "tree_id": "cde2f49517de105fe52bb7aa05bf7d686186219f",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/0e686c3101fabfb84920af21866326630a41c9d2"
        },
        "date": 1790593942666,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9508,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "128419 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9508,
            "unit": "ns/op",
            "extra": "128419 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "128419 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "128419 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "5ef7c95cf5291f286e95a2f0b4d073a43fc95952",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.47.0 to 1.47.1\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.47.0 to 1.47.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.47.0...v1.47.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.47.1\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-28T11:13:07Z",
          "tree_id": "15552678212abefb18f760fadfea24c104038569",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/5ef7c95cf5291f286e95a2f0b4d073a43fc95952"
        },
        "date": 1790594028445,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9434,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126492 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9434,
            "unit": "ns/op",
            "extra": "126492 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126492 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126492 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b9b7655176776a6caa5c77fbc9bcd16dbf415c11",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.5 to 1.33.6\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.5 to 1.33.6.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.5...config/v1.33.6)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.6\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-28T11:14:38Z",
          "tree_id": "4d61a2e37d81fdc90b15488e9fcbeeaf73ec59b0",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/b9b7655176776a6caa5c77fbc9bcd16dbf415c11"
        },
        "date": 1790594134677,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9396,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126908 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9396,
            "unit": "ns/op",
            "extra": "126908 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126908 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126908 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "5e8f436d9da0419f8fc9da6d865513805fd3e258",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.5 to 1.33.6 (#130)\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.5 to 1.33.6.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.5...config/v1.33.6)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.6\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-28T16:24:19-04:00",
          "tree_id": "4d61a2e37d81fdc90b15488e9fcbeeaf73ec59b0",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/5e8f436d9da0419f8fc9da6d865513805fd3e258"
        },
        "date": 1790627102286,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9437,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "126050 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9437,
            "unit": "ns/op",
            "extra": "126050 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "126050 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "126050 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "e14846d62071b235df8f8c9977612ede69173d96",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.107.0 to 1.113.4\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.107.0 to 1.113.4.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.107.0...service/s3/v1.113.4)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.113.4\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-09-28T20:27:18Z",
          "tree_id": "ec5ce4f46cc09853c637552cd1537cc27c4eb25d",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/e14846d62071b235df8f8c9977612ede69173d96"
        },
        "date": 1790627277422,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9373,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "128708 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9373,
            "unit": "ns/op",
            "extra": "128708 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "128708 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "128708 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c971ccbfe7122957a8098760224a24038cc2c2ef",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.107.0 to 1.113.4 (#128)\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.107.0 to 1.113.4.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.107.0...service/s3/v1.113.4)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.113.4\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-28T20:27:31Z",
          "tree_id": "ec5ce4f46cc09853c637552cd1537cc27c4eb25d",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/c971ccbfe7122957a8098760224a24038cc2c2ef"
        },
        "date": 1790627322747,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11443,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "105534 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11443,
            "unit": "ns/op",
            "extra": "105534 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "105534 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "105534 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "2c8713068b9bd072c62796d9cef718b42fd88e6a",
          "message": "Bump debian from 12-slim to 13-slim (#126)\n\nBumps debian from 12-slim to 13-slim.\n\n---\nupdated-dependencies:\n- dependency-name: debian\n  dependency-version: 13-slim\n  dependency-type: direct:production\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-28T17:59:29-04:00",
          "tree_id": "9ef3d669f01ee61eaa8e7afeef7f37be0bc15b4c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/2c8713068b9bd072c62796d9cef718b42fd88e6a"
        },
        "date": 1790632806705,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11391,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "109464 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11391,
            "unit": "ns/op",
            "extra": "109464 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "109464 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "109464 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "08d58ca3429002b628dc3c2a1c4d1c91cb387de7",
          "message": "Bump codecov/codecov-action from 6 to 7 in /.github/workflows (#124)\n\nBumps [codecov/codecov-action](https://github.com/codecov/codecov-action) from 6 to 7.\n- [Release notes](https://github.com/codecov/codecov-action/releases)\n- [Changelog](https://github.com/codecov/codecov-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/codecov/codecov-action/compare/v6...v7)\n\n---\nupdated-dependencies:\n- dependency-name: codecov/codecov-action\n  dependency-version: '7'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-28T18:00:03-04:00",
          "tree_id": "132fb9436bb805cc43384f728d0965c4ed483df1",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/08d58ca3429002b628dc3c2a1c4d1c91cb387de7"
        },
        "date": 1790632846099,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9168,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "129950 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9168,
            "unit": "ns/op",
            "extra": "129950 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "129950 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "129950 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "ca02966ce28f2e4f1e9b6d8d369457a8694b95d7",
          "message": "Bump actions/setup-go from 6 to 7 in /.github/workflows (#123)\n\nBumps [actions/setup-go](https://github.com/actions/setup-go) from 6 to 7.\n- [Release notes](https://github.com/actions/setup-go/releases)\n- [Commits](https://github.com/actions/setup-go/compare/v6...v7)\n\n---\nupdated-dependencies:\n- dependency-name: actions/setup-go\n  dependency-version: '7'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-28T18:00:36-04:00",
          "tree_id": "bb6cfdfc80c376726ebc50c686ba0449d8af22e1",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/ca02966ce28f2e4f1e9b6d8d369457a8694b95d7"
        },
        "date": 1790632875884,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9299,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "125690 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9299,
            "unit": "ns/op",
            "extra": "125690 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "125690 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "125690 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "dc03491b9a1dbe82f9d48ff46849244d1809a766",
          "message": "Bump actions/checkout from 6 to 7 in /.github/workflows (#122)\n\nBumps [actions/checkout](https://github.com/actions/checkout) from 6 to 7.\n- [Release notes](https://github.com/actions/checkout/releases)\n- [Changelog](https://github.com/actions/checkout/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/actions/checkout/compare/v6...v7)\n\n---\nupdated-dependencies:\n- dependency-name: actions/checkout\n  dependency-version: '7'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-28T18:01:19-04:00",
          "tree_id": "9dbff919b1bee0f740214a78d255b7e4e1f28643",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/dc03491b9a1dbe82f9d48ff46849244d1809a766"
        },
        "date": 1790632915977,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 11399,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "109996 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 11399,
            "unit": "ns/op",
            "extra": "109996 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "109996 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "109996 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "f3c1b5c80ad94119f40d2d49bc7d0e65a17a0c07",
          "message": "Bump hadolint/hadolint-action from 3.3.0 to 3.5.0 in /.github/workflows (#121)\n\nBumps [hadolint/hadolint-action](https://github.com/hadolint/hadolint-action) from 3.3.0 to 3.5.0.\n- [Release notes](https://github.com/hadolint/hadolint-action/releases)\n- [Commits](https://github.com/hadolint/hadolint-action/compare/v3.3.0...v3.5.0)\n\n---\nupdated-dependencies:\n- dependency-name: hadolint/hadolint-action\n  dependency-version: 3.5.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-09-28T18:01:43-04:00",
          "tree_id": "38fd29c414f12109659b2b2b000e9eb5ddb63200",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/f3c1b5c80ad94119f40d2d49bc7d0e65a17a0c07"
        },
        "date": 1790632936303,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 7206,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "166324 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 7206,
            "unit": "ns/op",
            "extra": "166324 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "166324 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "166324 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "f6bcc7c123386b7c7dd6a5dd41804a93f609248b",
          "message": "Merge branch 'main' into dependabot/docker/golang-1.27.1-alpine3.24",
          "timestamp": "2026-09-28T18:02:28-04:00",
          "tree_id": "748b031aff33c4c41881e6d665b7a92985bb3caf",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/f6bcc7c123386b7c7dd6a5dd41804a93f609248b"
        },
        "date": 1790632986173,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8906,
            "unit": "ns/op\t    1152 B/op\t      14 allocs/op",
            "extra": "132144 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8906,
            "unit": "ns/op",
            "extra": "132144 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 1152,
            "unit": "B/op",
            "extra": "132144 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 14,
            "unit": "allocs/op",
            "extra": "132144 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "198982749+Copilot@users.noreply.github.com",
            "name": "copilot-swe-agent[bot]",
            "username": "Copilot"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "70c9f5776e53b154b346c160a58f7a48930c5b5c",
          "message": "Sync setup-go with Docker toolchain\n\nCo-authored-by: juliojimenez <648113+juliojimenez@users.noreply.github.com>",
          "timestamp": "2026-09-28T22:05:50Z",
          "tree_id": "054f2242411a6b1f4e7998401ea50174375c8e07",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/70c9f5776e53b154b346c160a58f7a48930c5b5c"
        },
        "date": 1790633333077,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8494,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "140364 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8494,
            "unit": "ns/op",
            "extra": "140364 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "140364 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "140364 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "d866fe71ddfa628030135852dbcabd5d254bb4b7",
          "message": "Bump golang from 1.26.8-alpine3.24 to 1.27.1-alpine3.24 (#120)\n\n* Bump golang from 1.26.8-alpine3.24 to 1.27.1-alpine3.24\n\nBumps golang from 1.26.8-alpine3.24 to 1.27.1-alpine3.24.\n\n---\nupdated-dependencies:\n- dependency-name: golang\n  dependency-version: 1.27.1-alpine3.24\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\n\n* Sync setup-go with Docker toolchain\n\nCo-authored-by: juliojimenez <648113+juliojimenez@users.noreply.github.com>\n\n---------\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>\nCo-authored-by: Julio Jimenez <julio@clickhouse.com>\nCo-authored-by: copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>\nCo-authored-by: juliojimenez <648113+juliojimenez@users.noreply.github.com>",
          "timestamp": "2026-09-28T22:09:00Z",
          "tree_id": "054f2242411a6b1f4e7998401ea50174375c8e07",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/d866fe71ddfa628030135852dbcabd5d254bb4b7"
        },
        "date": 1790633384317,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8343,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "139971 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8343,
            "unit": "ns/op",
            "extra": "139971 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "139971 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "139971 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "09feed738ae79fbdd9c030124a6600057655debb",
          "message": "fix(docker): Lib stage debian 13 update\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-28T22:45:56-04:00",
          "tree_id": "abfd87826adb093dc72e59e710353fc32ba78a5f",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/09feed738ae79fbdd9c030124a6600057655debb"
        },
        "date": 1790650004494,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8027,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "149628 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8027,
            "unit": "ns/op",
            "extra": "149628 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "149628 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "149628 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "88a16d75179ce928a6cf7e24f0b70e0cfc3e05c5",
          "message": "fix(docker): Lib stage debian 13 update\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-28T23:39:37-04:00",
          "tree_id": "2f381c54786300a2b605cf273d9d205e7e32f309",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/88a16d75179ce928a6cf7e24f0b70e0cfc3e05c5"
        },
        "date": 1790653230667,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8623,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "139294 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8623,
            "unit": "ns/op",
            "extra": "139294 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "139294 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "139294 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a585dd9116b4294fd17c6c8f2526a8ca9d13c57d",
          "message": "fix(docker): Lib stage debian 13 update (#131)\n\n* fix(docker): Lib stage debian 13 update\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n* fix(docker): Lib stage debian 13 update\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>\n\n---------\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-28T23:43:43-04:00",
          "tree_id": "2f381c54786300a2b605cf273d9d205e7e32f309",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/a585dd9116b4294fd17c6c8f2526a8ca9d13c57d"
        },
        "date": 1790653467828,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8623,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "137829 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8623,
            "unit": "ns/op",
            "extra": "137829 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "137829 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "137829 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "efdb4c140e7240360f4931de5abf3b323a15dc8c",
          "message": "feat(slack): Job Status Notification\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-29T01:42:36-04:00",
          "tree_id": "617312ccc787ad31accc7c0083eac54006b617aa",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/efdb4c140e7240360f4931de5abf3b323a15dc8c"
        },
        "date": 1790660718873,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8448,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "140876 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8448,
            "unit": "ns/op",
            "extra": "140876 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "140876 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "140876 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "0edfdfa765470e09503ea5fb520824d60449a420",
          "message": "feat(slack): Job Status Notification (#132)\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-29T01:49:25-04:00",
          "tree_id": "617312ccc787ad31accc7c0083eac54006b617aa",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/0edfdfa765470e09503ea5fb520824d60449a420"
        },
        "date": 1790661013614,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8517,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "142507 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8517,
            "unit": "ns/op",
            "extra": "142507 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "142507 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "142507 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "0edfdfa765470e09503ea5fb520824d60449a420",
          "message": "feat(slack): Job Status Notification (#132)\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-29T01:49:25-04:00",
          "tree_id": "617312ccc787ad31accc7c0083eac54006b617aa",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/0edfdfa765470e09503ea5fb520824d60449a420"
        },
        "date": 1790661296396,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 10890,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "110324 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 10890,
            "unit": "ns/op",
            "extra": "110324 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "110324 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "110324 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "distinct": true,
          "id": "387171c29becaaf59ff227a15e749e36b77c6ec5",
          "message": "feat(slack): slack-notify-on always|failure switch\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-29T12:20:24-04:00",
          "tree_id": "e9633f6f978368b55878f6294c966486eff7038e",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/387171c29becaaf59ff227a15e749e36b77c6ec5"
        },
        "date": 1790698883177,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 10449,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "108956 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 10449,
            "unit": "ns/op",
            "extra": "108956 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "108956 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "108956 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8f56974c32ee4468671b39117ae01ae8c9c5946f",
          "message": "feat(slack): slack-notify-on always|failure switch (#133)\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-29T12:26:56-04:00",
          "tree_id": "e9633f6f978368b55878f6294c966486eff7038e",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/8f56974c32ee4468671b39117ae01ae8c9c5946f"
        },
        "date": 1790699278072,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8582,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "141760 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8582,
            "unit": "ns/op",
            "extra": "141760 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "141760 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "141760 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8f56974c32ee4468671b39117ae01ae8c9c5946f",
          "message": "feat(slack): slack-notify-on always|failure switch (#133)\n\nSigned-off-by: Julio Jimenez <julio@julioj.com>",
          "timestamp": "2026-09-29T12:26:56-04:00",
          "tree_id": "e9633f6f978368b55878f6294c966486eff7038e",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/8f56974c32ee4468671b39117ae01ae8c9c5946f"
        },
        "date": 1790699511273,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8152,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "150014 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8152,
            "unit": "ns/op",
            "extra": "150014 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "150014 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "150014 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "d169c3cee958031cf2be25dd47ef2e5a7c775566",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.113.4 to 1.114.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.113.4 to 1.114.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.113.4...service/s3/v1.114.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.114.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-10-05T11:07:57Z",
          "tree_id": "c08c17e05590e13c9dddc8f57dfc403d1c08a412",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/d169c3cee958031cf2be25dd47ef2e5a7c775566"
        },
        "date": 1791198526807,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8542,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "139732 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8542,
            "unit": "ns/op",
            "extra": "139732 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "139732 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "139732 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7e75e2741462b11b6f6e632b738fab3634fe1f92",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.113.4 to 1.114.0 (#134)\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.113.4 to 1.114.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.113.4...service/s3/v1.114.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.114.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-09T08:55:04-04:00",
          "tree_id": "c08c17e05590e13c9dddc8f57dfc403d1c08a412",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/7e75e2741462b11b6f6e632b738fab3634fe1f92"
        },
        "date": 1791550553323,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8432,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "135550 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8432,
            "unit": "ns/op",
            "extra": "135550 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "135550 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "135550 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "2b4509ec92dd94ce27928a973df4d7473c2137df",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.47.1 to 1.47.3\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.47.1 to 1.47.3.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.47.1...v1.47.3)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.47.3\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-10-13T07:27:33Z",
          "tree_id": "87a91ce6ae901032a419a225410538039fb308ed",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/2b4509ec92dd94ce27928a973df4d7473c2137df"
        },
        "date": 1791876501725,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8073,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "142466 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8073,
            "unit": "ns/op",
            "extra": "142466 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "142466 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "142466 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "da86c114567b1fe0a2dc87251ac10a0b7a1e4b07",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.0 to 1.114.3\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.0 to 1.114.3.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.0...service/s3/v1.114.3)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.114.3\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-10-13T07:28:25Z",
          "tree_id": "86e30212a1948c440e4fd68f84b6d837576451a3",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/da86c114567b1fe0a2dc87251ac10a0b7a1e4b07"
        },
        "date": 1791876555187,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8610,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "139092 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8610,
            "unit": "ns/op",
            "extra": "139092 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "139092 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "139092 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "31115f0c031834b1ec9fb6dd74ec70d3e9d366f6",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.51.1 to 1.51.4\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.51.1 to 1.51.4.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.51.1...service/s3/v1.51.4)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.51.4\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-10-13T07:29:19Z",
          "tree_id": "acd6c18a10ebd6ddfa6c0ef20a1d6f2050a74206",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/31115f0c031834b1ec9fb6dd74ec70d3e9d366f6"
        },
        "date": 1791876596835,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 6752,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "186344 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 6752,
            "unit": "ns/op",
            "extra": "186344 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "186344 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "186344 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "f630e97f67c2d59d5b7a120e85f82122c8e31265",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.6 to 1.33.9\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.6 to 1.33.9.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.6...config/v1.33.9)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.9\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-10-13T07:30:11Z",
          "tree_id": "e977e7fa6090e852f4c8467c9e9c04f60226a9c6",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/f630e97f67c2d59d5b7a120e85f82122c8e31265"
        },
        "date": 1791876659723,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8411,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "142904 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8411,
            "unit": "ns/op",
            "extra": "142904 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "142904 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "142904 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "dc98278758c3a0abc459a045dec7ba23f39b1e4d",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.6 to 1.33.9 (#138)\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.6 to 1.33.9.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.6...config/v1.33.9)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.9\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-16T20:44:51-04:00",
          "tree_id": "e977e7fa6090e852f4c8467c9e9c04f60226a9c6",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/dc98278758c3a0abc459a045dec7ba23f39b1e4d"
        },
        "date": 1792197934984,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 10564,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "106855 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 10564,
            "unit": "ns/op",
            "extra": "106855 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "106855 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "106855 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "1e364cc749a3ecca73216549942d6e490f73be06",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.0 to 1.114.3\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.0 to 1.114.3.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.0...service/s3/v1.114.3)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.114.3\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-10-17T00:47:58Z",
          "tree_id": "ba79d60f77ed65a96f86819603f4cc6385e9b9c0",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/1e364cc749a3ecca73216549942d6e490f73be06"
        },
        "date": 1792198125764,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8564,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "138175 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8564,
            "unit": "ns/op",
            "extra": "138175 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "138175 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "138175 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "1a69d6a48f3e036584f6af4a1296ff4b80a40e68",
          "message": "Bump golang from 1.27.1-alpine3.24 to 1.27.2-alpine3.24\n\nBumps golang from 1.27.1-alpine3.24 to 1.27.2-alpine3.24.\n\n---\nupdated-dependencies:\n- dependency-name: golang\n  dependency-version: 1.27.2-alpine3.24\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-10-19T11:04:36Z",
          "tree_id": "4674ddbe5543e4dbf6eec5792d0c2d7b69b30d7e",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/1a69d6a48f3e036584f6af4a1296ff4b80a40e68"
        },
        "date": 1792407904698,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8473,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "143006 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8473,
            "unit": "ns/op",
            "extra": "143006 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "143006 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "143006 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "198982749+Copilot@users.noreply.github.com",
            "name": "copilot-swe-agent[bot]",
            "username": "Copilot"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "672efa462c7115bd848b2f7eaf8fcfd36fa58a96",
          "message": "Align CI Go toolchain with Docker builder\n\nCo-authored-by: juliojimenez <648113+juliojimenez@users.noreply.github.com>",
          "timestamp": "2026-10-19T18:48:06Z",
          "tree_id": "26864ee6e9033a7385b59ff07d2147dec10de014",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/672efa462c7115bd848b2f7eaf8fcfd36fa58a96"
        },
        "date": 1792435866107,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8473,
            "unit": "ns/op\t     896 B/op\t       7 allocs/op",
            "extra": "142353 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8473,
            "unit": "ns/op",
            "extra": "142353 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 896,
            "unit": "B/op",
            "extra": "142353 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "142353 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b1f17dbf0624383c4c3c5cbcacd2b5b47470db29",
          "message": "Bump golang from 1.27.1-alpine3.24 to 1.27.2-alpine3.24 (#139)\n\n* Bump golang from 1.27.1-alpine3.24 to 1.27.2-alpine3.24\n\nBumps golang from 1.27.1-alpine3.24 to 1.27.2-alpine3.24.\n\n---\nupdated-dependencies:\n- dependency-name: golang\n  dependency-version: 1.27.2-alpine3.24\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\n\n* Align CI Go toolchain with Docker builder\n\nCo-authored-by: juliojimenez <648113+juliojimenez@users.noreply.github.com>\n\n---------\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>\nCo-authored-by: copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>\nCo-authored-by: juliojimenez <648113+juliojimenez@users.noreply.github.com>",
          "timestamp": "2026-10-20T14:44:00-04:00",
          "tree_id": "26864ee6e9033a7385b59ff07d2147dec10de014",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/b1f17dbf0624383c4c3c5cbcacd2b5b47470db29"
        },
        "date": 1792521888074,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8252,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "141784 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8252,
            "unit": "ns/op",
            "extra": "141784 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "141784 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "141784 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "e98231653cc978c6e3d913594a6a07bea434694b",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.0 to 1.114.3 (#136)\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.0 to 1.114.3.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.0...service/s3/v1.114.3)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.114.3\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-20T18:19:30-04:00",
          "tree_id": "9fa9739447827d9855947ce9ac8d79907769c9bb",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/e98231653cc978c6e3d913594a6a07bea434694b"
        },
        "date": 1792534821667,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8369,
            "unit": "ns/op\t     896 B/op\t       7 allocs/op",
            "extra": "140482 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8369,
            "unit": "ns/op",
            "extra": "140482 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 896,
            "unit": "B/op",
            "extra": "140482 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "140482 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "9316cac6fd30569a0dd053ae3041425be7f4cfe5",
          "message": "Bump golang from 1.27.2-alpine3.24 to 1.27.3-alpine3.24\n\nBumps golang from 1.27.2-alpine3.24 to 1.27.3-alpine3.24.\n\n---\nupdated-dependencies:\n- dependency-name: golang\n  dependency-version: 1.27.3-alpine3.24\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-10-26T11:05:45Z",
          "tree_id": "ba1a5cf02504fdd91b4c9fe25d7dc60d4bbf58dc",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/9316cac6fd30569a0dd053ae3041425be7f4cfe5"
        },
        "date": 1793012792768,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8486,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "138822 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8486,
            "unit": "ns/op",
            "extra": "138822 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "138822 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "138822 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "544747f406e23f956b35ab1424496e20e4b5bf90",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.3 to 1.114.5\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.3 to 1.114.5.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.3...service/s3/v1.114.5)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.114.5\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-10-26T11:09:21Z",
          "tree_id": "c3a4d604de83f21ece53055fae7de5f566ed6cb7",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/544747f406e23f956b35ab1424496e20e4b5bf90"
        },
        "date": 1793013007587,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8408,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "142450 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8408,
            "unit": "ns/op",
            "extra": "142450 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "142450 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "142450 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "20bfb691184354df76636272f70ef8263d16391d",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.51.4 to 1.51.5\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.51.4 to 1.51.5.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.51.4...service/sts/v1.51.5)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.51.5\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-10-26T11:10:50Z",
          "tree_id": "73763171eaf97a28878893e0ea2b71fcfe1c2cdf",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/20bfb691184354df76636272f70ef8263d16391d"
        },
        "date": 1793013097309,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8493,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "139705 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8493,
            "unit": "ns/op",
            "extra": "139705 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "139705 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "139705 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "049668bc983add1993c967c7aab068a5ad46d48a",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.47.3 to 1.47.4\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.47.3 to 1.47.4.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.47.3...v1.47.4)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.47.4\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-10-26T11:12:19Z",
          "tree_id": "81b8b03154aa2d7977c26c05ce33c78c4a7b1bcd",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/049668bc983add1993c967c7aab068a5ad46d48a"
        },
        "date": 1793013187495,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8456,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "142441 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8456,
            "unit": "ns/op",
            "extra": "142441 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "142441 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "142441 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "1484e5747961973845d7d799cf9c00e4ed2381c3",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.9 to 1.33.10\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.9 to 1.33.10.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.9...config/v1.33.10)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.10\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-10-26T11:13:49Z",
          "tree_id": "e5f448c889eed43c539b7b930074b7f0ac5af434",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/1484e5747961973845d7d799cf9c00e4ed2381c3"
        },
        "date": 1793013277115,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8536,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "141966 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8536,
            "unit": "ns/op",
            "extra": "141966 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "141966 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "141966 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "3bb4df98581b272007effecea51081886987e1a6",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.9 to 1.33.12\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.9 to 1.33.12.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.9...config/v1.33.12)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.12\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-02T11:09:17Z",
          "tree_id": "21fc04c14181a92ca5ae754a0c7cdcbecb2b61fc",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/3bb4df98581b272007effecea51081886987e1a6"
        },
        "date": 1793617795017,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 6146,
            "unit": "ns/op\t     896 B/op\t       7 allocs/op",
            "extra": "187580 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 6146,
            "unit": "ns/op",
            "extra": "187580 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 896,
            "unit": "B/op",
            "extra": "187580 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "187580 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "ef7e616b6ee74cb946d47925c2040eff5739f9fe",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.47.3 to 1.47.5\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.47.3 to 1.47.5.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.47.3...v1.47.5)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.47.5\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-02T11:11:09Z",
          "tree_id": "09a86d45216d5ae9d15abed4f0be3d6f8954a96b",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/ef7e616b6ee74cb946d47925c2040eff5739f9fe"
        },
        "date": 1793617917363,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8285,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "139819 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8285,
            "unit": "ns/op",
            "extra": "139819 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "139819 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "139819 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c70924a0b51570a2d2ecd28f0e82d0576f308db1",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.3 to 1.114.6\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.3 to 1.114.6.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.3...service/s3/v1.114.6)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.114.6\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-02T11:12:31Z",
          "tree_id": "8ebd611f779afe18444c6e9bf4fa3b01ebe5f9d9",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/c70924a0b51570a2d2ecd28f0e82d0576f308db1"
        },
        "date": 1793617999044,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 4562,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "254580 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 4562,
            "unit": "ns/op",
            "extra": "254580 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "254580 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "254580 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "37557885ab10e673395e80f99104af414ae5aac7",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.51.4 to 1.51.6\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.51.4 to 1.51.6.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.51.4...service/sts/v1.51.6)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.51.6\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-02T11:14:03Z",
          "tree_id": "5a6a1d4405d075586dab7a80b0a6264ad0a18708",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/37557885ab10e673395e80f99104af414ae5aac7"
        },
        "date": 1793618081700,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 6046,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "199696 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 6046,
            "unit": "ns/op",
            "extra": "199696 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "199696 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "199696 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "63c25f0d079ad8b5409308b10c7fd628dd382dc3",
          "message": "Align CI Go toolchain with Docker builder (1.27.3)\n\nCopilot review on #140: the Dockerfile builder moved to golang:1.27.3-alpine3.24\nbut every actions/setup-go step in .github/workflows/tests.yml still selected\n1.27.2, so tests and govulncheck ran on a different toolchain than the shipped\nbinary. The test_security job failed on GO-2026-6809 (crypto/x509, fixed in\ngo1.27.3), reachable via internal/storage/s3.go:205 (io.Copy ->\nx509.Certificate.Verify).\n\n- Bump the seven go-version pins from 1.27.2 to 1.27.3.\n- Update the lockstep note in CLAUDE.md, which still said 1.27.1.\n\nVerified locally with go1.27.3 and govulncheck v1.9.0: \"No vulnerabilities found.\"\n\nCo-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>",
          "timestamp": "2026-11-05T04:56:26-05:00",
          "tree_id": "5e136e811573e4d9bb7ba6d735950ea32d798253",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/63c25f0d079ad8b5409308b10c7fd628dd382dc3"
        },
        "date": 1793872634817,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8225,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "141123 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8225,
            "unit": "ns/op",
            "extra": "141123 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "141123 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "141123 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "81497e02d8f949bbed03e78bb7cb8673901f62d2",
          "message": "Bump golang from 1.27.2-alpine3.24 to 1.27.3-alpine3.24 (#140)\n\n* Bump golang from 1.27.2-alpine3.24 to 1.27.3-alpine3.24\n\nBumps golang from 1.27.2-alpine3.24 to 1.27.3-alpine3.24.\n\n---\nupdated-dependencies:\n- dependency-name: golang\n  dependency-version: 1.27.3-alpine3.24\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\n\n* Align CI Go toolchain with Docker builder (1.27.3)\n\nCopilot review on #140: the Dockerfile builder moved to golang:1.27.3-alpine3.24\nbut every actions/setup-go step in .github/workflows/tests.yml still selected\n1.27.2, so tests and govulncheck ran on a different toolchain than the shipped\nbinary. The test_security job failed on GO-2026-6809 (crypto/x509, fixed in\ngo1.27.3), reachable via internal/storage/s3.go:205 (io.Copy ->\nx509.Certificate.Verify).\n\n- Bump the seven go-version pins from 1.27.2 to 1.27.3.\n- Update the lockstep note in CLAUDE.md, which still said 1.27.1.\n\nVerified locally with go1.27.3 and govulncheck v1.9.0: \"No vulnerabilities found.\"\n\nCo-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>\n\n---------\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>\nCo-authored-by: Julio Jimenez <julio@julioj.com>\nCo-authored-by: Claude Fable 5.1 <noreply@anthropic.com>",
          "timestamp": "2026-11-05T05:08:20-05:00",
          "tree_id": "5e136e811573e4d9bb7ba6d735950ea32d798253",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/81497e02d8f949bbed03e78bb7cb8673901f62d2"
        },
        "date": 1793873338799,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 6039,
            "unit": "ns/op\t     896 B/op\t       7 allocs/op",
            "extra": "191232 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 6039,
            "unit": "ns/op",
            "extra": "191232 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 896,
            "unit": "B/op",
            "extra": "191232 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "191232 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c3246a6f3b24545e8001de24023647efee4ab5fe",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.9 to 1.33.12 (#145)\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.9 to 1.33.12.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.9...config/v1.33.12)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.12\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-05T05:13:20-05:00",
          "tree_id": "ce78a8f76fb10fc6cd834d14b50c423e8d25fcc8",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/c3246a6f3b24545e8001de24023647efee4ab5fe"
        },
        "date": 1793873650974,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 10309,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "108510 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 10309,
            "unit": "ns/op",
            "extra": "108510 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "108510 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "108510 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "cac3375ef31bb92cd480739239c0cc9d01e3f1f7",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.3 to 1.114.6\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.3 to 1.114.6.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.3...service/s3/v1.114.6)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.114.6\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-05T10:16:54Z",
          "tree_id": "10fb72afd5b18188bdf207353c252a5cb2b75e72",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/cac3375ef31bb92cd480739239c0cc9d01e3f1f7"
        },
        "date": 1793873874004,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8295,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "140708 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8295,
            "unit": "ns/op",
            "extra": "140708 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "140708 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "140708 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "f3fa976d5ea657a2d2e3482591cae75d4da4092d",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.3 to 1.114.6 (#147)\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.3 to 1.114.6.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.3...service/s3/v1.114.6)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.114.6\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-05T05:27:12-05:00",
          "tree_id": "10fb72afd5b18188bdf207353c252a5cb2b75e72",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/f3fa976d5ea657a2d2e3482591cae75d4da4092d"
        },
        "date": 1793874476904,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8068,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "146461 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8068,
            "unit": "ns/op",
            "extra": "146461 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "146461 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "146461 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "f3fa976d5ea657a2d2e3482591cae75d4da4092d",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.3 to 1.114.6 (#147)\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.3 to 1.114.6.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.3...service/s3/v1.114.6)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.114.6\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-05T05:27:12-05:00",
          "tree_id": "10fb72afd5b18188bdf207353c252a5cb2b75e72",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/f3fa976d5ea657a2d2e3482591cae75d4da4092d"
        },
        "date": 1793876732562,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 10350,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "115111 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 10350,
            "unit": "ns/op",
            "extra": "115111 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "115111 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "115111 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@julioj.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "2c86762fe177ae895bf5e32e697db41f2adcaadb",
          "message": "docs: pin examples to v2.3.0 and bump image version labels\n\nPrepare the v2.3.0 release (next tag after v2.2.0):\n\n- README: the eleven workflow examples now pin `ClickHouse/ClickBOM@v2.3.0`\n  instead of `@main`, and the \"pin a tag\" example in the Versioning note\n  moves from v2.0.0 to v2.3.0.\n- Dockerfile: both `version` labels move from 2.2.0 to 2.3.0, as in the\n  v2.1.0 and v2.2.0 release commits.\n- CLAUDE.md: the consumer note said ClickHouse/sbom pins v2.0.0; it pins\n  v2.2.0 in all four workflows today.\n\nCo-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>",
          "timestamp": "2026-11-05T06:04:47-05:00",
          "tree_id": "130591ff484e02a0b36d04e4ec4bdbd354afd9e1",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/2c86762fe177ae895bf5e32e697db41f2adcaadb"
        },
        "date": 1793876738160,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8270,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "144085 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8270,
            "unit": "ns/op",
            "extra": "144085 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "144085 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "144085 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "576cdbd1ee0a11ee0258f74cd33a6ff9a1f58e56",
          "message": "docs: pin examples to v2.3.0 and bump image version labels (#149)\n\nPrepare the v2.3.0 release (next tag after v2.2.0):\n\n- README: the eleven workflow examples now pin `ClickHouse/ClickBOM@v2.3.0`\n  instead of `@main`, and the \"pin a tag\" example in the Versioning note\n  moves from v2.0.0 to v2.3.0.\n- Dockerfile: both `version` labels move from 2.2.0 to 2.3.0, as in the\n  v2.1.0 and v2.2.0 release commits.\n- CLAUDE.md: the consumer note said ClickHouse/sbom pins v2.0.0; it pins\n  v2.2.0 in all four workflows today.\n\nCo-authored-by: Claude Fable 5.1 <noreply@anthropic.com>",
          "timestamp": "2026-11-05T06:10:16-05:00",
          "tree_id": "130591ff484e02a0b36d04e4ec4bdbd354afd9e1",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/576cdbd1ee0a11ee0258f74cd33a6ff9a1f58e56"
        },
        "date": 1793877067036,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8460,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "138775 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8460,
            "unit": "ns/op",
            "extra": "138775 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "138775 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "138775 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "julio@clickhouse.com",
            "name": "Julio Jimenez",
            "username": "juliojimenez"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "576cdbd1ee0a11ee0258f74cd33a6ff9a1f58e56",
          "message": "docs: pin examples to v2.3.0 and bump image version labels (#149)\n\nPrepare the v2.3.0 release (next tag after v2.2.0):\n\n- README: the eleven workflow examples now pin `ClickHouse/ClickBOM@v2.3.0`\n  instead of `@main`, and the \"pin a tag\" example in the Versioning note\n  moves from v2.0.0 to v2.3.0.\n- Dockerfile: both `version` labels move from 2.2.0 to 2.3.0, as in the\n  v2.1.0 and v2.2.0 release commits.\n- CLAUDE.md: the consumer note said ClickHouse/sbom pins v2.0.0; it pins\n  v2.2.0 in all four workflows today.\n\nCo-authored-by: Claude Fable 5.1 <noreply@anthropic.com>",
          "timestamp": "2026-11-05T06:10:16-05:00",
          "tree_id": "130591ff484e02a0b36d04e4ec4bdbd354afd9e1",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/576cdbd1ee0a11ee0258f74cd33a6ff9a1f58e56"
        },
        "date": 1793877187563,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8354,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "142722 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8354,
            "unit": "ns/op",
            "extra": "142722 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "142722 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "142722 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "4e41347a634b7ecc66ef27466eedf2a00d8ce9e1",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.12 to 1.33.15\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.12 to 1.33.15.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.12...config/v1.33.15)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.15\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-09T11:08:37Z",
          "tree_id": "00a73b4ce5e6835a8614b290a81298839f7aed16",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/4e41347a634b7ecc66ef27466eedf2a00d8ce9e1"
        },
        "date": 1794222556221,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 6718,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "177436 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 6718,
            "unit": "ns/op",
            "extra": "177436 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "177436 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "177436 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "55fe311a0f1c22c3c038745b6b160e04dabb704a",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.47.5 to 1.47.7\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.47.5 to 1.47.7.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.47.5...v1.47.7)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.47.7\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-09T11:09:55Z",
          "tree_id": "fc02d04055044e303a6efa26c743fa23b9282f31",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/55fe311a0f1c22c3c038745b6b160e04dabb704a"
        },
        "date": 1794222635024,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8448,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "138579 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8448,
            "unit": "ns/op",
            "extra": "138579 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "138579 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "138579 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "9330f73822b09f3952ae35232f35aedd2edd66f0",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.51.6 to 1.51.8\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.51.6 to 1.51.8.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/sts/v1.51.6...service/fsx/v1.51.8)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.51.8\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-09T11:11:11Z",
          "tree_id": "8147849ead4206d6ff756cdd8d13ee7ce6b39c4b",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/9330f73822b09f3952ae35232f35aedd2edd66f0"
        },
        "date": 1794222713703,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 3860,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "301814 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 3860,
            "unit": "ns/op",
            "extra": "301814 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "301814 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "301814 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "cd322d17f7d5f007a5fccdb5f69eecd54f4b89d4",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.6 to 1.114.8\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.6 to 1.114.8.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.6...service/s3/v1.114.8)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.114.8\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-09T11:12:25Z",
          "tree_id": "f18fcb2ddb0d1d4445db163ac99a2fe63a6ba80f",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/cd322d17f7d5f007a5fccdb5f69eecd54f4b89d4"
        },
        "date": 1794222794462,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8682,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "131617 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8682,
            "unit": "ns/op",
            "extra": "131617 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "131617 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "131617 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b8d7d20aa285cdaad60f65f43719d590a0dab956",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.51.6 to 1.52.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.51.6 to 1.52.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/fsx/v1.51.6...service/s3/v1.52.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.52.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-16T11:08:50Z",
          "tree_id": "0c7d825f59ebba15d9449d4232e66c9b5fbc35aa",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/b8d7d20aa285cdaad60f65f43719d590a0dab956"
        },
        "date": 1794827377142,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8646,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "132939 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8646,
            "unit": "ns/op",
            "extra": "132939 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "132939 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "132939 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "5631730416e4ac6f01c073604ae9e22b96113e6b",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.6 to 1.114.10\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.6 to 1.114.10.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.6...service/s3/v1.114.10)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.114.10\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-16T11:10:10Z",
          "tree_id": "2338a48b144cf5d10478e92ea8f9cf6241f2103b",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/5631730416e4ac6f01c073604ae9e22b96113e6b"
        },
        "date": 1794827445985,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 6727,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "180094 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 6727,
            "unit": "ns/op",
            "extra": "180094 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "180094 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "180094 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8ad86ed357c116986bbf948d362bac3c77cf8c01",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.12 to 1.33.18\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.12 to 1.33.18.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.12...config/v1.33.18)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.18\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-16T11:11:18Z",
          "tree_id": "34165c8a9bb270d50e37434c1e1ee66ede3f2205",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/8ad86ed357c116986bbf948d362bac3c77cf8c01"
        },
        "date": 1794827524673,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 4683,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "252544 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 4683,
            "unit": "ns/op",
            "extra": "252544 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "252544 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "252544 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "77e264047651b470062da60538043434bf866a59",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.47.5 to 1.48.0\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.47.5 to 1.48.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.47.5...v1.48.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.48.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-16T11:12:33Z",
          "tree_id": "b16d37122da6fb324aca8596794c1fd1d7159514",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/77e264047651b470062da60538043434bf866a59"
        },
        "date": 1794827602560,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8827,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "131820 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8827,
            "unit": "ns/op",
            "extra": "131820 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "131820 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "131820 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "af6581ec96d4d9230d46cdf7a18ac4fbdf3c4a3e",
          "message": "Bump golang from 1.27.3-alpine3.24 to 1.27.4-alpine3.24\n\nBumps golang from 1.27.3-alpine3.24 to 1.27.4-alpine3.24.\n\n---\nupdated-dependencies:\n- dependency-name: golang\n  dependency-version: 1.27.4-alpine3.24\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-23T11:05:20Z",
          "tree_id": "ca4eda6a32bbdcb45fdf2cd73829b4c3edd92039",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/af6581ec96d4d9230d46cdf7a18ac4fbdf3c4a3e"
        },
        "date": 1795431971190,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8706,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "134524 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8706,
            "unit": "ns/op",
            "extra": "134524 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "134524 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "134524 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "9aac6b7da485644a045c1e7dbc66548007400ba1",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.51.6 to 1.53.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.51.6 to 1.53.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/fsx/v1.51.6...service/s3/v1.53.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.53.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-23T11:08:47Z",
          "tree_id": "102400aa850b038d672dbefb1331a03b05e09b39",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/9aac6b7da485644a045c1e7dbc66548007400ba1"
        },
        "date": 1795432180102,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8884,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "128143 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8884,
            "unit": "ns/op",
            "extra": "128143 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "128143 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "128143 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "018794ac72e354b9aaf03b7a3f08ba0e4461a808",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.6 to 1.116.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.6 to 1.116.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.6...service/s3/v1.116.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.116.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-23T11:10:05Z",
          "tree_id": "2ff2d21b2a65ff77b83d9186d1ec8adf4cd3c8f2",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/018794ac72e354b9aaf03b7a3f08ba0e4461a808"
        },
        "date": 1795432253627,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8576,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "135613 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8576,
            "unit": "ns/op",
            "extra": "135613 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "135613 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "135613 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "46f1fc1c60f22aa21183def62b0524d0530aa814",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.12 to 1.33.21\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.12 to 1.33.21.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.12...config/v1.33.21)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.21\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-23T11:11:17Z",
          "tree_id": "06a794fc143fc9fa11641f5b93710a0f55fd3e87",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/46f1fc1c60f22aa21183def62b0524d0530aa814"
        },
        "date": 1795432327654,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8705,
            "unit": "ns/op\t     896 B/op\t       7 allocs/op",
            "extra": "130111 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8705,
            "unit": "ns/op",
            "extra": "130111 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 896,
            "unit": "B/op",
            "extra": "130111 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "130111 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "1532df4c04c0d8db7d1aef1eb1fad5ca2220f85d",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.47.5 to 1.48.1\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.47.5 to 1.48.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.47.5...v1.48.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.48.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-30T11:08:25Z",
          "tree_id": "b28b4cb9908f0c16013db64b74fd62642df8707c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/1532df4c04c0d8db7d1aef1eb1fad5ca2220f85d"
        },
        "date": 1796036950550,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 4661,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "257178 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 4661,
            "unit": "ns/op",
            "extra": "257178 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "257178 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "257178 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "bbcf4ff18c68cf88e4185953ee4e570e3550a500",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.51.6 to 1.53.1\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.51.6 to 1.53.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/fsx/v1.51.6...service/s3/v1.53.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.53.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-30T11:09:40Z",
          "tree_id": "f19b0ee1e060869dc22fe417bc5cf2b40b1c7c57",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/bbcf4ff18c68cf88e4185953ee4e570e3550a500"
        },
        "date": 1796037025651,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 4675,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "249212 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 4675,
            "unit": "ns/op",
            "extra": "249212 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "249212 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "249212 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "da2e6c18718f9c17e84cb3a2e1611034f1bcc1ca",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.12 to 1.33.22\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.12 to 1.33.22.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.12...config/v1.33.22)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.22\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-30T11:10:55Z",
          "tree_id": "951d0a6176acb2453cbe22fcb381d745f32c5d90",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/da2e6c18718f9c17e84cb3a2e1611034f1bcc1ca"
        },
        "date": 1796037094624,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 6516,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "178462 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 6516,
            "unit": "ns/op",
            "extra": "178462 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "178462 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "178462 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8e5942f32480985f4ecda87dc3042ebfda5f8d31",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.6 to 1.116.1\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.6 to 1.116.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.6...service/s3/v1.116.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.116.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-11-30T11:12:09Z",
          "tree_id": "5834352bfd62f08deff6082fe8cd2b08b6b28725",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/8e5942f32480985f4ecda87dc3042ebfda5f8d31"
        },
        "date": 1796037169446,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8380,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "138668 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8380,
            "unit": "ns/op",
            "extra": "138668 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "138668 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "138668 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "1da0d91b0de68acd195d1ba2ddbab48590448ba3",
          "message": "Bump alpine from 3.24 to 3.25\n\nBumps alpine from 3.24 to 3.25.\n\n---\nupdated-dependencies:\n- dependency-name: alpine\n  dependency-version: '3.25'\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-07T11:04:28Z",
          "tree_id": "1db3a28b2f2291245b39d7208109285c102bcf26",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/1da0d91b0de68acd195d1ba2ddbab48590448ba3"
        },
        "date": 1796641516678,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8787,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "134551 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8787,
            "unit": "ns/op",
            "extra": "134551 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "134551 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "134551 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "d2cd9073a64746c662978662e5e37949f3caf7c4",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.51.6 to 1.54.0\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.51.6 to 1.54.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/fsx/v1.51.6...service/s3/v1.54.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.54.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-07T11:08:02Z",
          "tree_id": "5d0c8b8ef67e73f8612ef8c6d855e112dca8e202",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/d2cd9073a64746c662978662e5e37949f3caf7c4"
        },
        "date": 1796641729929,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 6987,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "170276 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 6987,
            "unit": "ns/op",
            "extra": "170276 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "170276 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "170276 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "31ebdb065238a40419f632fc8324601ec3a07ec6",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.12 to 1.33.26\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.12 to 1.33.26.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.12...config/v1.33.26)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.26\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-07T11:09:20Z",
          "tree_id": "5217ed430575689bb4ac69aae5d002fdd83f80bd",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/31ebdb065238a40419f632fc8324601ec3a07ec6"
        },
        "date": 1796641809134,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 6619,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "180658 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 6619,
            "unit": "ns/op",
            "extra": "180658 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "180658 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "180658 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "92704ae9a36f881992633b98a2daec21fb632a75",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.6 to 1.117.1\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.6 to 1.117.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.6...service/s3/v1.117.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.117.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-07T11:10:38Z",
          "tree_id": "ba5bc4a8e23fe2680c380e3bc4f294bf68402e13",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/92704ae9a36f881992633b98a2daec21fb632a75"
        },
        "date": 1796641887537,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8879,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "130933 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8879,
            "unit": "ns/op",
            "extra": "130933 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "130933 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "130933 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "4c3ba8b6ac1d3be4720b089c5d9c1a25b72f0293",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.47.5 to 1.49.0\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.47.5 to 1.49.0.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.47.5...v1.49.0)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.49.0\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-07T11:11:55Z",
          "tree_id": "6b398b59c80533dbd68dbd9a55ce3475b801dff9",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/4c3ba8b6ac1d3be4720b089c5d9c1a25b72f0293"
        },
        "date": 1796641963602,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8585,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "133934 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8585,
            "unit": "ns/op",
            "extra": "133934 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "133934 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "133934 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "960f41beebf80386eec80c504fbd831b768caa7d",
          "message": "Bump golang from 1.27.3-alpine3.24 to 1.27.5-alpine3.24\n\nBumps golang from 1.27.3-alpine3.24 to 1.27.5-alpine3.24.\n\n---\nupdated-dependencies:\n- dependency-name: golang\n  dependency-version: 1.27.5-alpine3.24\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-14T11:04:18Z",
          "tree_id": "cb386615d5335f4031f5de995010a61c00e80e8c",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/960f41beebf80386eec80c504fbd831b768caa7d"
        },
        "date": 1797246323420,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8762,
            "unit": "ns/op\t     896 B/op\t       7 allocs/op",
            "extra": "135026 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8762,
            "unit": "ns/op",
            "extra": "135026 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 896,
            "unit": "B/op",
            "extra": "135026 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "135026 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "059185467d48e7c9f0fcec4c68c2425af45b456c",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.12 to 1.33.30\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.12 to 1.33.30.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.12...config/v1.33.30)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.33.30\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-14T11:07:57Z",
          "tree_id": "c1244dbe3a9c2a5d68de51f89fa7424c15f387fe",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/059185467d48e7c9f0fcec4c68c2425af45b456c"
        },
        "date": 1797246541440,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 9133,
            "unit": "ns/op\t     896 B/op\t       7 allocs/op",
            "extra": "121234 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 9133,
            "unit": "ns/op",
            "extra": "121234 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 896,
            "unit": "B/op",
            "extra": "121234 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "121234 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "30b168cef3b9aca0ded20bf0eab3ce3e2e84ea86",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.51.6 to 1.56.1\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.51.6 to 1.56.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/fsx/v1.51.6...service/s3/v1.56.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.56.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-14T11:09:35Z",
          "tree_id": "67b575bac5fcc20df414bd67e624753dadb28f0e",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/30b168cef3b9aca0ded20bf0eab3ce3e2e84ea86"
        },
        "date": 1797246635735,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8255,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "136954 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8255,
            "unit": "ns/op",
            "extra": "136954 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "136954 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "136954 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8296cc34588606c26e326ce1fa4740b2677a4e28",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.6 to 1.118.1\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.6 to 1.118.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.6...service/s3/v1.118.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.118.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-14T11:11:13Z",
          "tree_id": "18454ff6da6236fdb1f5957cc816feab9dc8d194",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/8296cc34588606c26e326ce1fa4740b2677a4e28"
        },
        "date": 1797246728898,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8724,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "137331 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8724,
            "unit": "ns/op",
            "extra": "137331 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "137331 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "137331 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "d871a18edc0dd42b554c6681402af81c59f7c344",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.47.5 to 1.49.1\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.47.5 to 1.49.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.47.5...v1.49.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.49.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-14T11:12:50Z",
          "tree_id": "c2815628d6284b7d5a129027a89db3f65c7040a2",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/d871a18edc0dd42b554c6681402af81c59f7c344"
        },
        "date": 1797246826386,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8569,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "131917 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8569,
            "unit": "ns/op",
            "extra": "131917 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "131917 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "131917 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "eeebf5b828a4d18c9b61d56cf9e67f855c5b35de",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.12 to 1.34.2\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.12 to 1.34.2.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.12...config/v1.34.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.34.2\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-21T11:10:50Z",
          "tree_id": "5cad6d857d97e292c08d50ff4a5fd3475e651d08",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/eeebf5b828a4d18c9b61d56cf9e67f855c5b35de"
        },
        "date": 1797851600054,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 6406,
            "unit": "ns/op\t     896 B/op\t       7 allocs/op",
            "extra": "185740 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 6406,
            "unit": "ns/op",
            "extra": "185740 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 896,
            "unit": "B/op",
            "extra": "185740 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "185740 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8733e6998dce8bc9e98819408cbc0c3b9741e03a",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.6 to 1.119.2\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.6 to 1.119.2.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.6...service/s3/v1.119.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.119.2\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-21T11:12:07Z",
          "tree_id": "184a22e5ad8b58371bae7b0d7ddfbffc3045ed66",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/8733e6998dce8bc9e98819408cbc0c3b9741e03a"
        },
        "date": 1797851666934,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 4600,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "252199 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 4600,
            "unit": "ns/op",
            "extra": "252199 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "252199 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "252199 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a7130128bbd56f683b42cfa5db94b77c051ecb63",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.51.6 to 1.57.2\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.51.6 to 1.57.2.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/fsx/v1.51.6...service/iot/v1.57.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.57.2\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-21T11:13:22Z",
          "tree_id": "7ac2e336b7949a051880fdcb599a6ddd95286d58",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/a7130128bbd56f683b42cfa5db94b77c051ecb63"
        },
        "date": 1797851722081,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8431,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "136544 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8431,
            "unit": "ns/op",
            "extra": "136544 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "136544 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "136544 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "56702bd33098c6e19c72fcd118a650939d51aa97",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.47.5 to 1.51.1\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.47.5 to 1.51.1.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.47.5...v1.51.1)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.51.1\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-21T11:14:38Z",
          "tree_id": "46c71dffdbddb26410f46a135d416ad563e4ca8b",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/56702bd33098c6e19c72fcd118a650939d51aa97"
        },
        "date": 1797851744811,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8763,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "132277 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8763,
            "unit": "ns/op",
            "extra": "132277 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "132277 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "132277 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "21319790da6ffb657fd9e72e947c345fe14b929c",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/s3 from 1.114.6 to 1.119.3\n\nBumps [github.com/aws/aws-sdk-go-v2/service/s3](https://github.com/aws/aws-sdk-go-v2) from 1.114.6 to 1.119.3.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/s3/v1.114.6...service/s3/v1.119.3)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/s3\n  dependency-version: 1.119.3\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-28T11:08:44Z",
          "tree_id": "77615fa65af1caf5f93e08e685eaf36f5ece30e0",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/21319790da6ffb657fd9e72e947c345fe14b929c"
        },
        "date": 1798456242266,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 4562,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "253129 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 4562,
            "unit": "ns/op",
            "extra": "253129 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "253129 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "253129 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "31cc25915002b8e8d6c2baeb4cc1b6f328621d64",
          "message": "Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.51.6 to 1.57.3\n\nBumps [github.com/aws/aws-sdk-go-v2/service/sts](https://github.com/aws/aws-sdk-go-v2) from 1.51.6 to 1.57.3.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/service/fsx/v1.51.6...service/sts/v1.57.3)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/service/sts\n  dependency-version: 1.57.3\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-28T11:09:40Z",
          "tree_id": "dca9310f4b06dcf3ec96583f53dfb6b2bae9bc21",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/31cc25915002b8e8d6c2baeb4cc1b6f328621d64"
        },
        "date": 1798456267964,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8673,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "135019 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8673,
            "unit": "ns/op",
            "extra": "135019 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "135019 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "135019 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "0f297fb533536b8d0959b94c9881c7fe84327802",
          "message": "Bump github.com/aws/aws-sdk-go-v2/config from 1.33.12 to 1.34.3\n\nBumps [github.com/aws/aws-sdk-go-v2/config](https://github.com/aws/aws-sdk-go-v2) from 1.33.12 to 1.34.3.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/config/v1.33.12...config/v1.34.3)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2/config\n  dependency-version: 1.34.3\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-28T11:10:32Z",
          "tree_id": "9d2ba0d7b80a59b59846240b8736e72c5897d8f1",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/0f297fb533536b8d0959b94c9881c7fe84327802"
        },
        "date": 1798456329193,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8757,
            "unit": "ns/op\t     896 B/op\t       7 allocs/op",
            "extra": "134762 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8757,
            "unit": "ns/op",
            "extra": "134762 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 896,
            "unit": "B/op",
            "extra": "134762 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "134762 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "cbb7c7f00fdc22276551fe2bc69b171925f1bc2f",
          "message": "Bump github.com/aws/aws-sdk-go-v2 from 1.47.5 to 1.51.2\n\nBumps [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) from 1.47.5 to 1.51.2.\n- [Release notes](https://github.com/aws/aws-sdk-go-v2/releases)\n- [Commits](https://github.com/aws/aws-sdk-go-v2/compare/v1.47.5...v1.51.2)\n\n---\nupdated-dependencies:\n- dependency-name: github.com/aws/aws-sdk-go-v2\n  dependency-version: 1.51.2\n  dependency-type: direct:production\n  update-type: version-update:semver-minor\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-28T11:11:25Z",
          "tree_id": "728f0b94cc3e4e134433f2ba13e40849e924f807",
          "url": "https://github.com/ClickHouse/ClickBOM/commit/cbb7c7f00fdc22276551fe2bc69b171925f1bc2f"
        },
        "date": 1798456392168,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkDetectSBOMFormat",
            "value": 8330,
            "unit": "ns/op\t     897 B/op\t       7 allocs/op",
            "extra": "140684 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - ns/op",
            "value": 8330,
            "unit": "ns/op",
            "extra": "140684 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - B/op",
            "value": 897,
            "unit": "B/op",
            "extra": "140684 times\n4 procs"
          },
          {
            "name": "BenchmarkDetectSBOMFormat - allocs/op",
            "value": 7,
            "unit": "allocs/op",
            "extra": "140684 times\n4 procs"
          }
        ]
      }
    ]
  }
}