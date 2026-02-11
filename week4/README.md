# Week 4: Security Logging and Alerting Failures (A09:2025)

## Overview

Security Logging and Alerting Failures occur when applications fail to properly log security-relevant events, monitor for suspicious activity, or alert on potential attacks. Without proper logging and alerting, breaches cannot be detected, and incident response becomes nearly impossible.

## Background

Security Logging & Alerting Failures is ranked #9 in the OWASP Top Ten 2025. This category emphasizes not just logging but the alerting function needed to induce action on relevant logging events. This category is incredibly difficult to test for and has minimal representation in CVE/CVSS data (only 723 CVEs), but can be very impactful for visibility, incident alerting, and forensics.

### Score Table

| CWEs Mapped | Max Incidence Rate | Avg Incidence Rate | Max Coverage | Avg Coverage | Avg Weighted Exploit | Avg Weighted Impact | Total Occurrences | Total CVEs |
| ----------- | ------------------ | ------------------ | ------------ | ------------ | -------------------- | ------------------- | ----------------- | ---------- |
| 5           | 11.33%             | 3.91%              | 85.96%       | 46.48%       | 7.19                 | 2.65                | 260,288           | 723        |

## Common Vulnerabilities Demonstrated

### Insufficient Logging (CWE-778)

Critical security events such as failed logins, access control failures, and high-value transactions are not logged or logged inconsistently.

**Example:**

```
// Vulnerable: No logging of failed login attempts
if (password !== user.password) {
  return { error: "Invalid credentials" };
}
```

### Sensitive Data in Logs (CWE-532)

Passwords, credit card numbers, personal identifiable information (PII), or other sensitive data is written to log files.

**Example:**

```
// Vulnerable: Logging sensitive information
console.log(`User ${username} logged in with password ${password}`);
```

### Log Injection (CWE-117)

User-controlled input is written to log files without proper encoding, allowing attackers to inject malicious content or forge log entries.

**Example:**

```
// Vulnerable: Direct inclusion of user input in logs
console.log(`User login attempt: ${username}`);
// Attacker input: "admin\n[INFO] Authorized admin access"
```

### Missing Audit Trail

No integrity controls to prevent tampering or deletion of logs, making forensic analysis unreliable.

### No Alerting Mechanism

Even when logs capture security events, there are no alerts or monitoring to notify security teams of potential attacks in real-time.

## Exercises

### Vulnerable Application

The vulnerable version demonstrates multiple logging failures:

1. **No Authentication Logging**: Failed login attempts are not recorded
2. **Sensitive Data Exposure**: Passwords and tokens are logged in plaintext
3. **Log Injection Vulnerability**: User input is directly included in logs without sanitization
4. **No Audit Trail**: Security events lack context and timestamps
5. **No Alerting**: Suspicious patterns go unnoticed
6. **Logs Visible to Users**: Error messages expose internal log information

**To Run:**

```bash
cd vulnerable
docker-compose up
```

Access at: http://localhost:3005

**Test Scenarios:**

1. Try multiple failed login attempts - notice no rate limiting or alerts
2. Login with a username containing newline characters to inject fake log entries
3. Observe how sensitive data (passwords, tokens) appears in logs
4. Try to access logs endpoint without proper authorization
5. Notice how errors expose stack traces and internal information

### Secure Application

The secure version implements proper logging and alerting:

1. **Comprehensive Logging**: All security events are logged with context
2. **Sensitive Data Protection**: Passwords and tokens are never logged
3. **Log Sanitization**: User input is sanitized before logging
4. **Structured Logging**: JSON format for easy parsing and analysis
5. **Alerting System**: Suspicious patterns trigger alerts
6. **Rate Limiting Detection**: Multiple failed attempts are flagged
7. **Audit Trail**: Immutable log entries with integrity checks

**To Run:**

```bash
cd secure
docker-compose up
```

Access at: http://localhost:3006

## Key Vulnerabilities (CWEs)

- **CWE-117**: Improper Output Neutralization for Logs
- **CWE-223**: Omission of Security-relevant Information
- **CWE-532**: Insertion of Sensitive Information into Log File
- **CWE-778**: Insufficient Logging
- **CWE-779**: Logging of Excessive Data

## How to Prevent

1. **Log Security Events**: Ensure all login, access control, and server-side input validation failures are logged with sufficient context
2. **Protect Sensitive Data**: Never log passwords, tokens, PII, or other sensitive information
3. **Sanitize Log Input**: Encode user-controlled data before including in logs to prevent injection
4. **Use Structured Logging**: Generate logs in formats that log management solutions can easily consume (JSON, etc.)
5. **Implement Alerting**: Set up alerts for suspicious patterns like brute force attacks
6. **Protect Log Integrity**: Use append-only storage or cryptographic integrity checks
7. **Monitor Continuously**: Implement real-time monitoring for active attacks
8. **Create Audit Trails**: Maintain immutable records of security-relevant transactions
9. **Establish Response Plans**: Have incident response procedures ready for when alerts trigger

## Example Attack Scenarios

**Scenario #1:** A children's health plan provider's website operator couldn't detect a breach due to a lack of monitoring and logging. An external party informed the health plan provider that an attacker had accessed and modified thousands of sensitive health records of more than 3.5 million children. The data breach could have been in progress since 2013, a period of more than seven years.

**Scenario #2:** A major Indian airline had a data breach involving more than ten years' worth of personal data of millions of passengers, including passport and credit card data. The breach occurred at a third-party cloud hosting provider, who only notified the airline after significant delay.

**Scenario #3:** A major European airline suffered a GDPR reportable breach caused by payment application security vulnerabilities. Attackers harvested more than 400,000 customer payment records. The airline was fined 20 million pounds due to inadequate logging and detection capabilities.

## Learning Objectives

By completing this exercise, you should understand:

- Why logging and alerting are critical for security incident detection
- How to properly log security events without exposing sensitive data
- How log injection attacks work and how to prevent them
- The importance of structured logging for analysis and alerting
- How to implement alerting for suspicious activities
- The role of audit trails in forensic investigations
- Best practices for log integrity and protection

## Additional Resources

- [OWASP Top Ten 2025 - A09](https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [CWE-778: Insufficient Logging](https://cwe.mitre.org/data/definitions/778.html)
- [NIST 800-61r2 Incident Response Guide](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final)
