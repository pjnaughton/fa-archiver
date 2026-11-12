#!/bin/python3

import statistics as s
import sys


def main():
    str = sys.stdin.read()
    i_list = [int(val) for val in str.replace("\n", " ").split()]
    print(f"Mean: {s.mean(i_list)}, stddev: {s.stdev(i_list)}, max: {max(i_list)}, min: {min(i_list)}")

if '__name__' == '__main__':
    main()

