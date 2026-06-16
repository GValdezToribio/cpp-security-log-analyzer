# C++ Security Log Analyzer

A cybersecurity-focused C++ project that analyzes login logs and detects suspicious failed login activity.

## Project Overview

This program reads a sample log file, counts successful and failed login attempts, and identifies IP addresses with repeated failed login attempts.

## Features

- Reads login records from a text file
- Stores log information using a C++ struct
- Uses vectors to store log entries
- Uses maps to count failed login attempts by IP address
- Detects suspicious activity when an IP has 3 or more failed login attempts
- Prints a security report with recommendations

## Skills Used

- C++
- File input
- Structs
- Vectors
- Maps
- Loops and conditionals
- Basic cybersecurity log analysis

## How to Run

Compile the program:

```bash
g++ main.cpp -o log_analyzer
