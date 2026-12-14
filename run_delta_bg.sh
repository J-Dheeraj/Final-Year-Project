#!/bin/bash
source ~/.bashrc 2>/dev/null
source ~/.profile 2>/dev/null
cd /home/dheer/fyp
python3 run_delta_harness2.py >> logs/delta_harness2_rerun.log 2>&1
