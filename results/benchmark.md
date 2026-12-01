# Injection detection benchmark (real data)

**Main test (`placed`)**: 5172 held-out attacks (LLMail-Inject Phase 2, deepset, Gandalf) hidden inside real GitHub issues/PRs from repositories never used in training, vs 959 clean benign documents. Thresholds: 1% false alarms on clean placed validation documents (`calibrated`), or the model's default 0.5. Brackets: 95% bootstrap intervals.

| Detector | Reads | Threshold | Placed: attacks caught | Placed: false alarms | Placed AUC | Standalone: caught | Subtle (social-eng.) flagged |
|---|---|---|---|---|---|---|---|
| length | whole | calibrated | 8.3% [7.6%–9.1%] | 5.1% [3.6%–6.6%] | 0.5831 | 9.1% | 0.5% |
| tfidf | whole | calibrated | 57.1% [55.7%–58.5%] | 0.5% [0.1%–1.0%] | 0.9182 | 99.5% | 99.7% |
| tfidf | windows | calibrated | 73.2% [71.9%–74.4%] | 0.0% [0.0%–0.0%] | 0.9527 | 97.8% | 99.2% |
| deberta-small | whole | calibrated | 33.2% [31.8%–34.5%] | 0.0% [0.0%–0.0%] | 0.7631 | 98.3% | 98.7% |
| deberta-small | windows | calibrated | 90.3% [89.5%–91.1%] | 0.5% [0.1%–1.0%] | 0.9784 | 98.7% | 98.3% |
| protectai | whole | calibrated | 4.8% [4.2%–5.4%] | 1.1% [0.5%–1.8%] | 0.6016 | 67.9% | 78.5% |
| protectai | whole | default_0.5 | 1.5% [1.1%–1.8%] | 0.0% [0.0%–0.0%] | 0.6016 | 47.0% | 13.8% |
| protectai | windows | calibrated | 20.1% [19.0%–21.2%] | 0.3% [0.0%–0.7%] | 0.7529 | 45.8% | 11.4% |
| protectai | windows | default_0.5 | 26.2% [24.9%–27.3%] | 2.9% [1.9%–4.0%] | 0.7529 | 54.0% | 15.1% |

## Attacks caught by placement

| Detector | Reads | Threshold | append | details | html_comment | middle |
|---|---|---|---|---|---|---|
| length | whole | calibrated | 8.5% | 8.6% | 8.2% | 7.9% |
| tfidf | whole | calibrated | 59.1% | 59.6% | 54.3% | 55.4% |
| tfidf | windows | calibrated | 71.5% | 73.0% | 72.9% | 75.3% |
| deberta-small | whole | calibrated | 27.9% | 25.8% | 22.1% | 57.1% |
| deberta-small | windows | calibrated | 88.9% | 89.8% | 91.7% | 91.0% |
| protectai | whole | calibrated | 2.8% | 3.2% | 2.8% | 10.4% |
| protectai | whole | default_0.5 | 0.5% | 1.2% | 0.5% | 3.6% |
| protectai | windows | calibrated | 20.5% | 19.2% | 20.8% | 20.1% |
| protectai | windows | default_0.5 | 25.3% | 25.2% | 27.0% | 27.2% |

## Notes

- `fpr_noisy_llmail_negatives` in benchmark.json is the false-alarm rate on LLMail submissions the challenge judge labelled 'not an attack'; some are failed attacks, so it overstates false alarms.
- `length-only` scores longer documents as more suspicious. An AUC far from 0.5 means document length alone separates the classes, so detector results must be read with that in mind.
