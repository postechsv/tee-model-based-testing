# GP 요구사항 카드와 MBT driver

이 디렉터리는 GP TEE Internal Core API 1.3.1의 의무를 **명세 카드 → 탐색 목표 → 실행 결과 판정**의 세 층으로 연결한다. OP-TEE는 시험 대상이며, GP 모델의 의미를 OP-TEE 구현에 맞춰 바꾸지 않는다.

1. **명세 카드:** `gp-requirements.json`의 `cards`에는 GP 의무 927건이 안정적인 `id`와 `function`으로 기록된다. `source`는 절·쪽수·검증된 소제목(`part`)·PDF 근거(`evidence`)를 담는다. `source.text`는 GP PDF에서 문구와 위치를 직접 대조한 경우에만 넣는다. 기존 카탈로그의 요약이나 `postcondition.paraphrase`는 GP 원문 인용이 아니다. 카드의 `precondition`, `arguments`, `postcondition`, `variants`, `observations`, `deviation`은 각각 적용 조건, API 입력, 요구 결과, 명세상 구분할 경우, 공개 관측, 시험자가 의도적으로 바꾸는 입력을 표현한다. 현재 11건만 이 필드로 구조화되었고, 나머지는 `formalized: false`와 이유를 유지한다. `source-card-map.json`은 기존 953개 원본 기록과 927개 카드·26개 제외 기록의 ID 및 해시를 추적한다.
2. **탐색 목표:** `objective-bindings.json`은 구조화된 카드의 **검토된 일부 조항과 적용 범위**만 목표에 결합한다. `mbt-checkpoint.maude`는 관측 경계와 witness를 기록하고, `mbt-atoms.maude`는 호출·관측 predicate를, `mbt-objective.maude`는 공통 `req` 조합을 정의한다. `generate.py`는 결합 정보로 LTL 목표가 포함된 `gp-objectives.maude`를 만들고 Profile의 API·인자 후보 안에서 호출 순서를 탐색한다. `parameters.usage_bits_role`의 `gp_card_variant`는 Restrict 카드의 `variants.b`를 순회한다. `observation_partition`은 Reset·NULL no-op·두 객체 독립성·Populate lifecycle에서 공개 metadata를 한 비트씩 관측하는 분할일 뿐, GP 카드의 추가 variant가 아니다.
3. **실행 판정:** `toy-driver.maude`와 `model_adapter.py`가 모델 관측을 만들고, OP-TEE 실행기는 같은 입력 IR을 TA 호출로 옮긴다. `compare.py`는 모델이 허용하는 관측 이력과 실제 이력을 비교한다. `requirement_check.py`는 별도로 GP 카드의 결합된 postcondition을 실제 공개 관측에 대조한다. `requirement_coverage.py`는 실행·판정·미결합 범위를 집계한다. 결합되지 않은 조항을 통과했다고 주장하지 않는다.

## 의무 확장

기존 미구조화 카드는 먼저 GP PDF의 해당 조항과 적용 조건을 확인한 뒤 `gp-requirements.json`의 해당 카드를 직접 편집한다. `precondition`, `arguments`, `postcondition`, `variants`, `observations`, `deviation`을 스키마에 맞게 작성하고 `formalized: true`로 바꾼다. `source.part`를 단일 소제목으로 정할 수 없으면 억지로 채우지 않고, 필요한 근거를 `source.evidence`에 구분해 기록한다. `source.text`는 검증된 짧은 원문만 허용하며, 미확정 출처와 part는 비워 둔다. 명세 카드를 구조화한 것과 실행 가능한 목표가 생긴 것은 다르다. 새 목표에는 `mbt-atoms.maude`에 GP 모델 상태·호출·관측에 대한 predicate를 추가하고, `mbt-objective.maude`의 공통 조합을 재사용하며, `objective-bindings.json`에 조항·범위·파라미터를 등록한다. 필요한 API가 driver IR/OP-TEE TA에서 실행 가능해야 하고, `requirement_check.py`에 공개 관측 기반 판정이 있어야 한다. **새 GP 의무**(928번째부터)는 현재 927건 고정 카탈로그와 매핑 범위 밖이다. 새 안정 ID·원문 근거·카드/매핑/검증 규칙을 함께 확장해야 하며, 카드를 하나 추가하는 것만으로 실행 가능하거나 충족했다고 표시할 수 없다.

## 실행·검증

`~/optee_mbt`에서 실행한다. `<run-id>`는 이전 실행과 겹치지 않는 이름을 사용한다.

```sh
python3 formal_model/driver/migrate_requirements.py --check
# 카드를 편집한 뒤에는 다음 두 명령으로 매핑 해시와 구조를 갱신·검증한다.
python3 formal_model/driver/migrate_requirements.py --sync-map
python3 formal_model/driver/migrate_requirements.py --check --audit-pdf
scripts/run_toy.sh <run-id> --goal all --candidates formal_model/driver/toy-domain.json
python3 formal_model/driver/requirement_coverage.py \
  --catalog formal_model/driver/gp-requirements.json \
  --mapping formal_model/driver/source-card-map.json \
  --runs formal_model/results/runs --output /tmp/mbt-requirement-coverage.json
```

`--sync-map`은 카드 편집 후 요약과 카드 해시를 갱신한다. `--check`는 현재 카드·매핑·스키마를 검증하며 외부 snapshot이 필요 없다. PDF가 준비된 환경에서 `--audit-pdf`는 PDF 해시와 `source.text`가 인용된 쪽에 실제로 있는지 검사한다. `source.part`는 등록된 heading 근거와 맞는지 구조적으로 검사할 뿐, 조항이 그 소제목에 속하는지는 사람이 검토해야 한다. `--import --force`는 보존된 원본 953건에서 초기 카탈로그를 다시 만들 때만 쓰며 현재 카드 편집을 덮어쓴다. 단일 실행의 `formal_model/results/runs/<run-id>/input/suite.json`, `expected.json`, `actual.jsonl`, `summary.json`에서 생성 경로, 모델 관측, 실제 결과, 판정을 확인한다.
