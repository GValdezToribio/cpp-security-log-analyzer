#include <iostream>
#include <fstream>
#include <string>
#include <map>
#include <vector>

using namespace std;

struct LogEntry {
    string date;
    string time;
    string ipAddress;
    string username;
    string status;
};

vector<string> splitLine(string line) {
    vector<string> parts;
    string current = "";

    for (char ch : line) {
        if (ch == ' ') {
            if (!current.empty()) {
                parts.push_back(current);
                current = "";
            }
        } else {
            current += ch;
        }
    }

    if (!current.empty()) {
        parts.push_back(current);
    }

    return parts;
}

LogEntry createLogEntry(vector<string> parts) {
    LogEntry entry;

    entry.date = parts[0];
    entry.time = parts[1];
    entry.ipAddress = parts[2];
    entry.username = parts[3];
    entry.status = parts[4];

    return entry;
}

void analyzeLogs(vector<LogEntry> logs) {
    map<string, int> failedAttemptsByIP;
    map<string, int> successfulAttemptsByIP;
    int totalFailed = 0;
    int totalSuccess = 0;

    for (LogEntry entry : logs) {
        if (entry.status == "FAILED") {
            failedAttemptsByIP[entry.ipAddress]++;
            totalFailed++;
        } else if (entry.status == "SUCCESS") {
            successfulAttemptsByIP[entry.ipAddress]++;
            totalSuccess++;
        }
    }

    cout << "===================================" << endl;
    cout << "     C++ Security Log Analyzer      " << endl;
    cout << "===================================" << endl;

    cout << "\nTotal log entries: " << logs.size() << endl;
    cout << "Successful logins: " << totalSuccess << endl;
    cout << "Failed logins: " << totalFailed << endl;

    cout << "\nFailed Login Attempts by IP:" << endl;
    cout << "----------------------------" << endl;

    for (auto item : failedAttemptsByIP) {
        cout << item.first << " -> " << item.second << " failed attempts" << endl;
    }

    cout << "\nSuspicious Activity Report:" << endl;
    cout << "---------------------------" << endl;

    bool suspiciousFound = false;

    for (auto item : failedAttemptsByIP) {
        if (item.second >= 3) {
            cout << "WARNING: IP " << item.first
                 << " has " << item.second
                 << " failed login attempts." << endl;
            suspiciousFound = true;
        }
    }

    if (!suspiciousFound) {
        cout << "No suspicious activity detected." << endl;
    }

    cout << "\nSecurity Recommendation:" << endl;
    cout << "------------------------" << endl;
    cout << "- Review IPs with repeated failed login attempts." << endl;
    cout << "- Consider locking accounts after multiple failed attempts." << endl;
    cout << "- Use strong passwords and multi-factor authentication." << endl;
    cout << "- Monitor logs regularly for unusual behavior." << endl;
}

int main() {
    ifstream file("sample_logs.txt");
    vector<LogEntry> logs;
    string line;

    if (!file) {
        cout << "Error: Could not open sample_logs.txt" << endl;
        cout << "Make sure the file is in the same folder as main.cpp." << endl;
        return 1;
    }

    while (getline(file, line)) {
        if (line.empty()) {
            continue;
        }

        vector<string> parts = splitLine(line);

        if (parts.size() == 5) {
            LogEntry entry = createLogEntry(parts);
            logs.push_back(entry);
        }
    }

    file.close();

    analyzeLogs(logs);

    return 0;
}