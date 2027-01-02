# Defect patterns in libraries that read foreign input

Per pattern: how to recognize it, what triggers it, what fixes it. "judge" names the lead of
`cargo judge publish-check`; without one, the code has to be read.

## Numbers and text against the specification

| Pattern | Trigger | Fix |
|---|---|---|
| `str::parse::<f64>()` accepts `inf`, `infinity`, `nan` in any case, `1.`, `.5`, `1e999` (infinite). judge: `float_parse` | these values; the standard says which are valid (XSD: `INF` yes, `inf` no) | check the grammar before parsing, then `is_finite()`. Deny lists miss spellings. |
| NaN travels on: `NaN as u8 == 0`, `NaN <= x` is false, `clamp` keeps NaN | `rgb(nan, 0, 0)` became black instead of invalid | reject at the input |
| `to_lowercase()` folds Unicode. judge: `unicode_case` | a keyword with U+212A instead of k | `eq_ignore_ascii_case` where the specification says ASCII |
| `char::is_whitespace` and `trim()` accept Unicode spaces | U+00A0 between two tokens | the whitespace set of the format |
| `i64::MIN % -1` and `/ -1` panic in release builds too | exactly these values | `checked_rem`, `checked_div` |
| `+` and `*` wrap silently in release builds, `as` truncates | largest value of the type | `checked_*`, `try_from` |
| Variable shift inside a loop (`1u16 << (n + 1)`). judge: `shift_in_loop` | shift distance reaches type width: wraps in release and can loop forever | bound the shift distance or use `checked_shl` |
| `.unwrap_or_default()` hides a read or parse error. judge: `silent_default` | missing/corrupt data silently looks empty or zero | propagate the error or document why empty is valid |

## Cutting, searching, replacing

| Pattern | Trigger | Fix |
|---|---|---|
| `s[..p.len()]`, `s[s.len() - 9..]` cut inside a character; a length check does not help. judge: `str_slice` | umlaut, emoji or typographic quote at the cut | `get(..n)`, `strip_prefix`, `strip_suffix` |
| `.replace("$a", ...)` one after another also hits `$ab`, and inserted values are replaced again. judge: `placeholder_replace` | two names, one the start of the other | replace in one pass, longest name first |
| `.find("//")` also matches in strings, paths, queries | the separator in quotes | tokenizer instead of text search |
| Failed lookahead has consumed the delimiter | incomplete construct right before `"`, `<`, `;` | remember the position and reset it |
| "Process again" without progress: endless loop | an element that changes no state | every round consumes input or changes state; fuzz with a time limit |

## Caches and state

| Pattern | Trigger | Fix |
|---|---|---|
| Address and length of a text as cache key. judge: `address_key` | several temporary strings of equal length: the allocator reuses the address, the cache returns the wrong entry | the text itself or an id as key |
| Handwritten `PartialEq` or `Hash` leaves out a new field | two values that differ only there | derive, or destructure without `..` so that a new field fails to compile |
| Cached value depends on more than its key | same key, other document, scope or variable | all inputs in the key |

## Just missing the standard

| Pattern | Trigger | Fix |
|---|---|---|
| Only the first text node is read | comment inside text: `ab<!-- c -->cd` becomes `ab` | join all text nodes |
| Patterns of a standard go to the `regex` crate untranslated | XSD: `^` and `$` are ordinary characters | translate |
| Comparison as text instead of value | `1.0` and `1`, base64 with spaces | equality as the standard defines it |
| The test pins the wrong behavior | green test, standard says otherwise | the standard wins; name the test in the report |

## Small input, large effort

| Pattern | Trigger | Fix |
|---|---|---|
| Recursion without a limit. judge: `recursion` (direct and intra-file mutual) | 100,000 opening brackets in a thread with 2 MiB of stack | depth counter with an error; `Drop`, `Clone` and `Debug` of deep trees recurse too |
| New recursion beside an existing depth counter | nested input of the new kind | the same counter for all of them |
| A limit ends the work without a word. judge: `silent_limit` | input just above the limit: the result says "nothing found" | an error or "not checked" with the reason |
| Product of two numbers as memory size | `colspan * rowspan`, width * height | limit before reserving |
| `with_capacity(length_from_the_file)` | false length in the header | limit to the rest of the input |
| References that multiply or run in a circle | 30 levels, each pointing twice to the next | total budget, set of visited nodes |
| Limit per file instead of in total | a chain of many flat files | one counter over all files |
| A binary form avoids the parser's limits | deep tree with a valid checksum | check the same depth when reading |
| Expensive step per node | double the input and measure: four times the time is quadratic | remember the result, build an index first |

## Boundary to C and WebAssembly

Behind `#[wasm_bindgen]` a panic is a trap: the caller gets no error, and the instance is unusable
afterwards. judge: `boundary_panic` shows indexing, `unwrap` and `assert` in the exported function and
in functions it transitively calls in the same file. Triggers: length 0, a length that does not fit the buffer, index at the end, a
position inside a UTF-16 or UTF-8 character.

## Performance: note the suspicion, do not claim it

- whole input copied to `Vec<char>` or position lists first (judge: `chars_collected`)
- compiled regex, expression, index or interner rebuilt on every call instead of kept with the schema
- `.map(expensive).fold(...)`, or `.any` after `collect`: does not stop early
- no short path for the normal case (ASCII only, no findings, equal lines)
