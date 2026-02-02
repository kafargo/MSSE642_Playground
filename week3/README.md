# Week 3: Broken Access Control (A01:2025)

## Overview

Broken Access Control vulnerabilities occur when applications fail to properly enforce what users are allowed to do. This allows attackers to act outside of their intended permissions, potentially accessing, modifying, or deleting data they shouldn't have access to.

## Background

Access control remains the #1 vulnerability in the OWASP Top Ten 2025. In testing, 100% of applications were found to have some form of broken access control. This category has the highest number of occurrences and the second highest number of related CVEs.

## Common Vulnerabilities Demonstrated

### Insecure Direct Object References (IDOR)

Users can access resources by manipulating identifiers in the URL or API requests without proper authorization checks.

**Example:**

```
GET /api/users/123 - Should only be accessible by user 123 or admins
GET /api/accounts/456 - Can view any account by changing the ID
```

### Missing Function Level Access Control

Sensitive administrative functions are accessible to regular users by directly accessing URLs or API endpoints.

**Example:**

```
GET /api/admin/users - Admin endpoint accessible without authentication
DELETE /api/users/123 - Delete operation has no authorization check
```

### Horizontal Privilege Escalation

Users can access or modify resources belonging to other users at the same privilege level.

**Example:**

```
PUT /api/users/456/profile - User 123 can modify user 456's profile
```

### Vertical Privilege Escalation

Regular users can perform administrative actions or access privileged resources.

**Example:**

```
POST /api/admin/users - Regular user can create admin accounts
```

## Exercises

### Vulnerable Application

The vulnerable version demonstrates multiple access control issues:

1. **IDOR Vulnerability**: Users can view and edit any user's profile by changing the user ID
2. **Missing Authorization**: Admin endpoints are accessible without proper role checks
3. **Horizontal Escalation**: Users can modify other users' data
4. **Vertical Escalation**: Regular users can access admin functions
5. **Force Browsing**: Sensitive endpoints lack authentication checks

**To Run:**

```bash
cd vulnerable
docker-compose up
```

Access at: http://localhost:3003

**Test Scenarios:**

1. Create a user account (regular role)
2. Note your user ID from the response
3. Try accessing `/api/users/1` (another user's data)
4. Try accessing `/api/admin/users` (admin endpoint)
5. Try modifying another user's profile via `/api/users/2`
6. Try accessing `/api/users/1/sensitive` (sensitive data)

### Secure Application

The secure version implements proper access controls:

1. **Authentication Required**: All endpoints verify user session
2. **Authorization Checks**: Role-based access control for admin functions
3. **Resource Ownership**: Users can only access their own resources
4. **Session Management**: Secure session handling with proper invalidation
5. **Deny by Default**: Access is explicitly granted, not assumed

**To Run:**

```bash
cd secure
docker-compose up
```

Access at: http://localhost:3004

## Key Vulnerabilities (CWEs)

- **CWE-200**: Exposure of Sensitive Information to an Unauthorized Actor
- **CWE-284**: Improper Access Control
- **CWE-285**: Improper Authorization
- **CWE-352**: Cross-Site Request Forgery (CSRF)
- **CWE-425**: Direct Request ('Forced Browsing')
- **CWE-639**: Authorization Bypass Through User-Controlled Key
- **CWE-862**: Missing Authorization
- **CWE-863**: Incorrect Authorization

## How to Prevent

1. **Deny by Default**: Except for public resources, require explicit authorization
2. **Implement Once, Reuse**: Create centralized access control mechanisms
3. **Enforce Ownership**: Verify users can only access their own resources
4. **Server-Side Enforcement**: Never rely on client-side checks
5. **Log Failures**: Monitor and alert on access control violations
6. **Rate Limiting**: Protect against automated exploitation
7. **Session Management**: Properly invalidate sessions and use short-lived tokens

## Learning Objectives

By completing this exercise, you should understand:

- How broken access control vulnerabilities work
- The difference between authentication and authorization
- How to implement role-based access control (RBAC)
- How to validate resource ownership before granting access
- The importance of server-side authorization checks
- How to properly design access control mechanisms

## Additional Resources

- [OWASP Top Ten 2025 - A01](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP Testing Guide - Authorization](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/README)
