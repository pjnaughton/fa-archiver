#!/bin/python3

import statistics as s
import sys


str_ = sys.stdin.read()
i_list = [int(val) for val in str_.replace("\n", " ").split()][1:]
print(f"Mean: {int(s.mean(i_list))}, stddev: {int(s.stdev(i_list))}, max: {max(i_list)}, min: {min(i_list)}")

