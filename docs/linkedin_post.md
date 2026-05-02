---
# LinkedIn Post — для публикации от имени персонажа
---

🔴 Открытый исходный код: PromptStrike — фреймворк для red-team тестирования LLM

Последние полгода я изучал не только классический пентест, но и безопасность больших языковых моделей. 
Результат — инструмент, который я сегодня выкладываю в открытый доступ.

**Что делает PromptStrike:**
→ Автоматизирует тестирование prompt injection (прямой и косвенный)
→ Пробует извлечь системный промпт и данные обучения
→ Тестирует обход фильтров через Base64, Unicode, ROT13, Zero-width chars
→ Проверяет устойчивость к token-flooding DoS
→ Генерирует структурированные отчёты по OWASP LLM Top-10 и MITRE ATLAS

**Почему это важно:**
LLM встраивают в продакшн: поддержку, code review, внутренние поисковики. 
При этом классические сканеры типа Burp Suite или sqlmap эти угрозы не покрывают. 
PT-01 (prompt injection) и PT-03 (system prompt extraction) — это новые SQLi.

**Стек:** Python 3.10+, YAML-пейлоады, CLI на Click, отчёты в JSON и Markdown

**Протестировано на:** self-hosted Mistral, LLaMA 3, публичные bug bounty программы с LLM-скоупом

📎 github.com/SocratDecard/PromptStrike

Если работаете в AI safety, red team или AppSec — буду рад фидбеку и контрибьюторам.

#LLMSecurity #PromptInjection #RedTeam #AIサfeты #OpenSource #PenTest #CyberSecurity #OWASP

---
