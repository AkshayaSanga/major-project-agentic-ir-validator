@echo off
setlocal
set PYTHONPATH=src

set N=40
set DO_PUSH=0
for %%A in (%*) do (
    if /I "%%A"=="--push" (
        set DO_PUSH=1
    ) else (
        set N=%%A
    )
)

echo === [1/6] air.run_eval (llama3.1:8b, n=%N%) ===
python -m air.run_eval --n %N% --seed 0 --ollama llama3.1:8b
if errorlevel 1 exit /b 1

echo === [2/6] air.run_eval (qwen2.5:7b, n=%N%) ===
python -m air.run_eval --n %N% --seed 0 --ollama qwen2.5:7b
if errorlevel 1 exit /b 1

echo === [3/6] scripts\run_experiments.py (llama3.1:8b + qwen2.5:7b, seeds 0 1 2, n=%N%) ===
python scripts\run_experiments.py --models llama3.1:8b qwen2.5:7b --seeds 0 1 2 --n %N%
if errorlevel 1 exit /b 1

echo === [4/6] scripts\curve.py (llama3.1:8b, n=%N%) ===
python scripts\curve.py --model llama3.1:8b --n %N% --seed 0
if errorlevel 1 exit /b 1

echo === [5/6] scripts\make_annotation.py (n=%N%) ===
python scripts\make_annotation.py --n %N% --seed 0
if errorlevel 1 exit /b 1

echo === [6/6] scripts\export_paper_tables.py ===
python scripts\export_paper_tables.py
if errorlevel 1 exit /b 1

echo.
echo Done! All unified tables are in results\PAPER_TABLES.md and results\paper_tables\*.csv

if "%DO_PUSH%"=="1" (
    echo === Pushing outputs to GitHub ===
    git add results annotation
    git commit -m "Update experiment outputs and paper tables (n=%N%)"
    if errorlevel 1 (
        echo Nothing new to commit or commit skipped.
    ) else (
        git push
        if errorlevel 1 exit /b 1
    )
)
