# MYCELIUM — техническая капсула agent-led setup

Статус: implementation slice v0.3, source candidate.

## Зачем это нужно

Пользователь приходит на GitHub, передаёт MYCELIUM своему установленному
агенту и получает настройку под фактический harness на этой машине. MYCELIUM
не пытается угадать конфигурацию заранее и не превращается в универсальный
OS-installer.

Рабочий путь:

```text
GitHub → Send to Your Agent → discovery → план изменений → подтверждение
      → минимальная правка → doctor → verified / partial / blocked
```

## Границы

MYCELIUM может сформировать handoff, проверить его структуру и сохранить отчёт.
Он не читает значения credentials, auth или secrets, не запускает vendor
process и не меняет конфигурацию внешнего harness сам.

Внешний агент выполняет discovery и выбранный adapter workflow. Любое изменение
vendor-конфига, выдача полномочий, отправка запроса или remediation требуют
отдельного подтверждения пользователя. После изменения агент обязан показать
результат `doctor` и вернуть структурированный report.

Синтетическая проверка, package/source evidence и live vendor acceptance идут
по разным осям. Synthetic probe никогда не повышает статус приложения до live.

## Handoff contract

Команда:

```text
python MYCELIUM.pyz --home .mycelium harness handoff --format markdown
python MYCELIUM.pyz --home .mycelium harness handoff hermes --format json
```

Команда формирует `mycelium.harness.handoff.v1` и сохраняет его в
`.mycelium/harness/<profile>/handoffs/<handoff_id>.json`.

`handoff_id` считается SHA-256 канонического payload без изменяемого времени.
Одинаковое состояние даёт одинаковый ID. Handoff содержит:

- stat-only observations профиля, команды и наличие конфигурационных путей;
- digest локального descriptor;
- обязательный workflow `discover → version/config → adapter → plan → approval
  → apply → doctor → report`;
- кандидатов adapter только из известного registry protocol;
- признак `selection_blocked` для `protocol probe pending` и неизвестного пути;
- политику минимальных изменений, rollback и post-apply verification;
- правило `no blind retry` и bounded remediation после нового подтверждения;
- ожидаемую схему report.

Markdown — это человекочитаемая оболочка того же handoff. Второй независимый
контракт для prompt-текста не создаётся.

## Report contract

Команда агента:

```text
python MYCELIUM.pyz --home .mycelium harness report report.json
```

Она принимает `mycelium.harness.report.v1`, проверяет связь с сохранённым
handoff и атомарно сохраняет отчёт в
`.mycelium/harness/<profile>/reports/<handoff_id>.json`.

Допустимые статусы: `verified`, `partial`, `blocked`, `experimental`.

Отчёт обязан содержать:

- `handoff_id`, `profile_id`, `checks`, `planned_changes`, `applied_changes`;
- `approval` с digest плана, подтверждёнными scope и инициатором;
- `remediations` и `next_action`;
- для каждой проверки `evidence_kind`: `source`, `package`, `synthetic` или
  `live`.

`verified` без live evidence отклоняется. Для `partial` и `blocked` нужен хотя
бы один remediation с причиной, scope, риском, rollback и способом проверки.
При `applied_changes` обязательно описывается approval evidence. Report только
фиксирует утверждение агента и не создаёт полномочие задним числом.

Отчёт immutable для одного `handoff_id`: повтор того же payload идемпотентен,
другой payload с тем же ID даёт conflict. Credential-like поля и неизвестные
верхнеуровневые поля отклоняются. Vendor state через report не меняется.

## Remediation policy

При `partial` или `blocked` агент сначала называет наблюдаемую причину, затем
предлагает ограниченный ремонт. Вариант ремонта содержит:

```text
cause → scope → risk → rollback → verification → approval_required
```

Агент не запускает бесконечные попытки и не повторяет неизвестный внешний
эффект. Для одного подтверждённого cause допускается одна bounded remediation,
после неё снова выполняется doctor. Если исход запроса неизвестен, сначала
читается статус или receipt, и только потом выбирается следующий шаг.

## Источник состояния

Registry и stat-only doctor остаются источником локальных наблюдений. Handoff и
report хранятся в MYCELIUM home и не заменяют vendor evidence. Поле
`product_verified` не повышается автоматически от записи report. Live acceptance
остаётся отдельным этапом пайплайна.

## Реализационные этапы

1. Handoff builder и Markdown renderer с детерминированным digest.
2. Report validator, атомарное immutable-хранилище и metadata в doctor.
3. Profile-specific adapters по одному harness за раз.
4. Для каждого adapter — synthetic/offline checks, затем отдельная live
   acceptance и точечный rollback.

Большой installer и автоматический remediation loop в этот контракт не входят.
