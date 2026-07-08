# 🌐 Network Scanner

> **A lightweight network discovery and port scanning tool written in Python.**

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.x-blue?logo=python&logoColor=white" alt="Python"/>
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey" alt="Platform"/>
  <img src="https://img.shields.io/badge/No%20Dependencies-Pure%20Python-brightgreen" alt="No Dependencies"/>
  <img src="https://img.shields.io/badge/Status-✅%20Fully%20Functional-success" alt="Status"/>
</p>

---

## 📖 Table of Contents
- [📌 Features](#-features)
- [🛠️ How It Works](#️-how-it-works)
- [🚀 Installation](#-installation)
- [💻 Usage](#-usage)
- [📊 Example Output](#-example-output)
- [📁 Project Structure](#-project-structure)
- [🧠 Key Concepts](#-key-concepts)
- [📄 License](#-license)

---

## 📌 Features

| Feature | Description |
|---------|-------------|
| ✅ **Host Discovery** | Ping-based scanning to find live devices |
| ✅ **Port Scanning** | TCP connect scan with multithreading |
| ✅ **OS Fingerprinting** | Guess OS from TTL values |
| ✅ **Export Results** | Save to JSON and TXT files |
| ✅ **Customizable** | Choose network prefix, port range, IP range |
| ✅ **Performance** | Multi-threaded for fast scanning |

---

## 🛠️ How It Works

```mermaid
graph TD
    A[Start] --> B[Input network prefix]
    B --> C[Input port range]
    C --> D[Input IP range]
    D --> E[Ping each IP]
    E --> F{Host alive?}
    F -->|Yes| G[Scan ports]
    F -->|No| H[Skip]
    G --> I[Collect open ports]
    I --> J[Guess OS from TTL]
    J --> K[Display results]
    K --> L[Export to JSON/TXT]
    L --> M[End]
