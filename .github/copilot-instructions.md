---
description: "Guidelines for writing Node.js and JavaScript code"
applyTo: "**/*.js, **/*.mjs, **/*.cjs"
---

# Project Overview

- This project is designed to be demonstration of various security vulnerabilities and best practices in Node.js applications.
- This is part of a security class, all exercises will reside in their own folder under the main project directory, one for each week, and each week corresponds to a specific security topic.
- each week's folder should contain a README.md file that describes the specific vulnerabilities and exercises for that week.
- each exercise should be its own executable and self contained site, that contains a docker file to run it locally.
- when running docker-compose down, all data should be removed, so that the next time it is run, it starts from a clean state, and the container should be removed as well.

# Code Generation Guidelines

## Coding standards

- Use JavaScript with ES2022 features and Node.js (20+) ESM modules
- Use Node.js built-in modules and avoid external dependencies where possible
- Ask the user if you require any additional dependencies before adding them
- Always use async/await for asynchronous code, and use 'node:util' promisify function to avoid callbacks
- Keep the code simple and maintainable
- Use descriptive variable and function names
- Do not add comments unless absolutely necessary, the code should be self-explanatory
- Never use `null`, always use `undefined` for optional values
- Prefer functions over classes
- all code must be well commented for someone who is not familiar with the topic to understand it easily, and well structured for students to learn

## Documentation

- When adding new features or making significant changes, update the README.md file where necessary
- Update the links to 'Week' in the readme after adding new weeks
- All weeks should follow the same format and structure

## User interactions

- Ask questions if you are unsure about the implementation details, design choices, or need clarification on the requirements
- Always answer in the same language as the question, but use english for the generated content like code, comments or docs
