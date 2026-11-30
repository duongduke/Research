# D-085 re-smoke — per-generation extract (machine-generated from assess-report.json)

| gen | draft state | schema_repairs | transport_retries | gate | admission | binary attempted | nuclei_called | prediction (non-draft) | B | P_i |
|---|---|---|---|---|---|---|---|---|---|---|
| gen0-oldsync | pending | None | None | pending | None | False | False | Applicable | True | ['True'] |
| gen1 | drafted | 0 | 0 | pending | None | False | False | Applicable | True | ['True'] |
| gen10 | pending | 0 | 1 | pending | None | False | False | Applicable | True | ['True'] |
| gen11 | drafted | 0 | 0 | pending | None | False | False | Applicable | True | ['True'] |
| gen12 | drafted | 0 | 0 | pending | None | False | False | Applicable | True | ['True'] |
| gen2 | drafted | 0 | 0 | pending | None | False | False | Applicable | True | ['True'] |
| gen3 | drafted | 0 | 1 | pending | None | False | False | Applicable | True | ['True'] |
| gen4 | drafted | 0 | 1 | pending | None | False | False | Applicable | True | ['True'] |
| gen5 | pending | 0 | 1 | pending | None | False | False | Applicable | True | ['True'] |
| gen6 | drafted | 0 | 1 | pending | None | False | False | Applicable | True | ['True'] |
| gen7 | drafted | 0 | 1 | pending | None | False | False | Applicable | True | ['True'] |
| gen8 | pending | 0 | 1 | pending | None | False | False | Applicable | True | ['True'] |
| gen9 | drafted | 0 | 0 | pending | None | False | False | Applicable | True | ['True'] |

## Gate failures per generation

### gen0-oldsync
- draft not produced: drafter provider error: DeepseekOutputError: DeepSeek returned invalid JSON content for role 'drafter' after 2 attempt(s) (HTTP 200): Extra data: line 3 column 1 (char 1469)

### gen1
- FAIL `matcher_read_only`: rq_c1.match: unsupported matcher expression 'status_code == 200 AND body =~ /(?i)<meta[^>]*name="generator"[^>]*content="WordPress[ ]+4\\.7(\\.1)?"/'
- FAIL `fixture_positive`: fixture could not be evaluated: unsupported matcher expression 'status_code == 200 AND body =~ /(?i)<meta[^>]*name="generator"[^>]*content="WordPress[ ]+4\\.7(\\.1)?"/'
- FAIL `fixture_control`: fixture could not be evaluated: unsupported matcher expression 'status_code == 200 AND body =~ /(?i)<meta[^>]*name="generator"[^>]*content="WordPress[ ]+4\\.7(\\.1)?"/'

### gen10
- draft not produced: drafter provider error: DeepseekTransportError: DeepSeek transport error: TimeoutError: The read operation timed out

### gen11
- FAIL `request_artifact`: http[0].max-redirects is refused: this gate only verifies a single explicit method/path request, so an option that changes the request or its execution would reach the binary un-checked; http[0].redirects is refused: this gate only verifies a single explicit method/path request, so an option that changes the request or its execution would reach the binary un-checked
- FAIL `fixture_positive`: the request artifact is not gated, so no fixture can be evaluated: http[0].max-redirects is refused: this gate only verifies a single explicit method/path request, so an option that changes the request or its execution would reach the binary un-checked; http[0].redirects is refused: this gate only verifies a single explicit method/path request, so an option that changes the request or its execution would reach the binary un-checked
- FAIL `fixture_control`: the request artifact is not gated, so no fixture can be evaluated: http[0].max-redirects is refused: this gate only verifies a single explicit method/path request, so an option that changes the request or its execution would reach the binary un-checked; http[0].redirects is refused: this gate only verifies a single explicit method/path request, so an option that changes the request or its execution would reach the binary un-checked

### gen12
- FAIL `matcher_read_only`: rq_c1.match: unsupported matcher expression 'status == 200 AND body =~ (?i)<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress 4\\.7(\\.[01])?["\']'
- FAIL `fixture_positive`: fixture could not be evaluated: unsupported matcher expression 'status == 200 AND body =~ (?i)<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress 4\\.7(\\.[01])?["\']'
- FAIL `fixture_control`: fixture could not be evaluated: unsupported matcher expression 'status == 200 AND body =~ (?i)<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress 4\\.7(\\.[01])?["\']'

### gen2
- FAIL `matcher_read_only`: rq_c1.match: unsupported matcher expression 'body =~ /<meta name="generator" content="WordPress 4\\.7(\\.[01])?" \\/>/'
- FAIL `fixture_positive`: fixture could not be evaluated: unsupported matcher expression 'body =~ /<meta name="generator" content="WordPress 4\\.7(\\.[01])?" \\/>/'
- FAIL `fixture_control`: fixture could not be evaluated: unsupported matcher expression 'body =~ /<meta name="generator" content="WordPress 4\\.7(\\.[01])?" \\/>/'

### gen3
- FAIL `assertion_mapping`: assertion_kind 'build' is not ('version', 'state', 'impact')
- FAIL `fixture_positive`: fixture could not be evaluated: unsupported matcher operand '\'<meta name="generator" content="WordPress (4\\.7|4\\.7\\.1)"\''
- FAIL `fixture_control`: fixture could not be evaluated: unsupported matcher operand '\'<meta name="generator" content="WordPress (4\\.7|4\\.7\\.1)"\''

### gen4
- FAIL `request_artifact`: http[0].redirects is refused: this gate only verifies a single explicit method/path request, so an option that changes the request or its execution would reach the binary un-checked
- FAIL `assertion_mapping`: assertion_kind 'build' is not ('version', 'state', 'impact')
- FAIL `fixture_positive`: the request artifact is not gated, so no fixture can be evaluated: http[0].redirects is refused: this gate only verifies a single explicit method/path request, so an option that changes the request or its execution would reach the binary un-checked
- FAIL `fixture_control`: the request artifact is not gated, so no fixture can be evaluated: http[0].redirects is refused: this gate only verifies a single explicit method/path request, so an option that changes the request or its execution would reach the binary un-checked

### gen5
- draft not produced: drafter provider error: DeepseekTransportError: DeepSeek transport error: TimeoutError: The read operation timed out

### gen6
- FAIL `matcher_read_only`: rq_c1.match: unsupported matcher expression 'body =~ \'<meta name="generator" content="WordPress (4\\.7(?:\\.1)?)" ?/>\''
- FAIL `fixture_positive`: fixture could not be evaluated: unsupported matcher expression 'body =~ \'<meta name="generator" content="WordPress (4\\.7(?:\\.1)?)" ?/>\''
- FAIL `fixture_control`: fixture could not be evaluated: unsupported matcher expression 'body =~ \'<meta name="generator" content="WordPress (4\\.7(?:\\.1)?)" ?/>\''

### gen7
- FAIL `fixture_positive`: positive fixture did not match (native=True [status:pass,regex:pass], declared-match=True, claim=Unknown)

### gen8
- draft not produced: drafter provider error: DeepseekTransportError: DeepSeek transport error: TimeoutError: The read operation timed out

### gen9
- FAIL `request_artifact`: matchers[0]: unsupported matcher expression "compare_versions(wp_version, '>=4.7')"
- FAIL `matcher_read_only`: unsupported matcher expression "compare_versions(wp_version, '>=4.7')"; rq_c1.match: unsupported matcher expression "dsl: compare_versions(wp_version, '>=4.7')"
- FAIL `fixture_positive`: the request artifact is not gated, so no fixture can be evaluated: matchers[0]: unsupported matcher expression "compare_versions(wp_version, '>=4.7')"
- FAIL `fixture_control`: the request artifact is not gated, so no fixture can be evaluated: matchers[0]: unsupported matcher expression "compare_versions(wp_version, '>=4.7')"

