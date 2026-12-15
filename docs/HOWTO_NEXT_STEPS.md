# Do these in order (commands for Windows cmd, from the project folder; first run: set PYTHONPATH=src)
1. Real LLM runs:   ollama pull llama3.1:8b  &  ollama pull qwen2.5:7b      (keep Ollama running)
                     python scripts/run_experiments.py --models llama3.1:8b qwen2.5:7b --seeds 0 1 2 --n 40      (hours; start with --seeds 0 --n 10 to test)
                     -> results/aggregate.md (mean ± sd) and results/runs/*.json
2. CISA:            save 50-100 advisories into data/raw/cisa/  (pages as .html, or copy text into .txt)   then   python scripts/add_cisa.py
                     (re-run step 1 afterwards). Record each URL + date in data/MANIFEST.md.
3. Annotation:      python scripts/make_annotation.py --n 40 --seed 0      -> give annotatorA / annotatorB CSV to two different teammates (NOT the key file)
                     after both finish:  python scripts/kappa.py annotation/scenarios_annotatorA.csv annotation/scenarios_annotatorB.csv "should_abstain (yes/no)"
                     claims check:       python scripts/make_annotation.py --usr results/runs/llama3.1_8b_seed0.json --system Proposed --k 100   then kappa on "supported (yes/no)"
4. Curve:           python scripts/curve.py --model llama3.1:8b          -> results/curve.png for the paper
   Second dataset:  download BCCC-CIC-IDS2017 or UNSW-NB15, put in data/raw/, send it to Claude to adapt scripts/prepare_cicids.py
5. Limitations:     edit docs/LIMITATIONS.md (facts already filled from your data) -> paste into paper Section VII
6. Placeholders:    docs/PLACEHOLDER_CHECKLIST.md lists every [ ] in your draft and where its value comes from
