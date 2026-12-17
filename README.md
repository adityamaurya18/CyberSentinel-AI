# CyberSentinel AI

### Agentic AI-Powered Security Intelligence Platform

CyberSentinel AI is a security intelligence application
combining multi-agent LLM orchestration, retrieval-augmented
generation, machine learning and automated evaluation.

It transforms security alerts into structured investigation
reports and supports interactive, context-aware analysis.

## Key Features

- LangGraph multi-agent orchestration
- LangChain tool calling for IOC and host enrichment
- Google Gemini cloud LLM integration
- ChromaDB vector database
- MITRE ATT&CK knowledge retrieval
- Identifier-aware RAG retrieval
- Human-in-the-loop approval workflow
- Alert-aware conversational AI assistant
- Isolation Forest anomaly detection
- Machine learning performance evaluation
- Automated RAG and LLM evaluation
- SQLite incident persistence
- Interactive Streamlit dashboards
- FastAPI REST API

## System Architecture

```mermaid
flowchart TD
    A[Security Alerts] --> B[Streamlit Dashboard]
    M[Security Log Features] --> N[Isolation Forest]
    N --> B
    B --> C[FastAPI Backend]
    C --> D[LangGraph Orchestrator]
    D --> E[Enrichment Agent]
    E --> F[Research Agent]
    F --> G[Report Agent]
    E --> H[Enrichment Tools]
    F --> I[ChromaDB Knowledge Base]
    G --> J{Human Approval Required?}
    J -->|Yes| K[Human Approval]
    J -->|No| L[Completed Report]
    K --> L
    C --> S[(SQLite Incident Database)]
    L --> B
    B --> Q[Alert-Aware AI Assistant]
    Q --> C
```

## Technology Stack

| Layer | Technology |
|---|---|
| Programming | Python 3.12 |
| LLM | Google Gemini |
| Embeddings | Google Generative AI Embeddings |
| Agent Framework | LangGraph |
| LLM Framework | LangChain |
| Vector Database | ChromaDB |
| Machine Learning | Scikit-learn |
| Anomaly Detection | Isolation Forest |
| Backend | FastAPI |
| Frontend | Streamlit |
| Database | SQLite |
| Testing | Pytest |
| Package Management | uv |

## RAG Optimization and Evaluation

The retrieval pipeline combines exact MITRE ATT&CK technique
identifier matching with semantic vector search fallback.

### Experimental Results

| Metric | Baseline | Optimized |
|---|---:|---:|
| Faithfulness | 100% | 100% |
| Answer Relevancy | 100% | 100% |
| Context Precision | 33.33% | 61.11% |
| Context Recall | 83.33% | 83.33% |
| Correctness | 95.83% | 91.67% |

Context precision improved by 27.78 percentage points,
approximately 83.3% relative to the baseline.

These results were measured using a six-question synthetic
benchmark and a custom LLM-based evaluation framework.
They are preliminary experimental results, not evidence of
production-level accuracy.

## Machine Learning Module

The Isolation Forest module identifies anomalous security
activity using aggregated features including:

- Failed login attempts
- Successful login attempts
- Unique users
- Unique source IP addresses
- Distinct destinations

The demonstration uses synthetic training and evaluation data.
Anomaly predictions support investigation rather than confirming
whether an attack has occurred.

## Application Pages

1. Alert Investigation and AI Assistant
2. Anomaly Detection
3. LLM and RAG Evaluation
4. Incident History and Analytics

## Installation

Python 3.12 and uv are recommended.

```powershell
uv venv --python 3.12 .venv
.\.venv\Scripts\Activate.ps1
uv pip install -r requirements-lock.txt
```

Create the environment configuration:

```powershell
Copy-Item .env.example .env
```

Configure the following environment variables:

```env
GOOGLE_API_KEY=your_api_key
GOOGLE_CHAT_MODEL=gemini-3.5-flash-lite
GOOGLE_EMBEDDING_MODEL=gemini-embedding-001
```

Model availability depends on the configured Google API account.

Build the knowledge base:

```powershell
python ingest_kb.py
```

Start the backend:

```powershell
python -m uvicorn api:app --reload
```

In a separate terminal, start the frontend:

```powershell
python -m streamlit run dashboard.py
```

Application: http://localhost:8501

API documentation: http://localhost:8000/docs

## Testing

```powershell
python -m pytest tests/ -v
uv pip check
```

Verified development results:

- 18 automated tests passed
- 138 packages checked
- No dependency conflicts detected

## Limitations

- Uses a small synthetic benchmark.
- Threat intelligence enrichment includes simulated data.
- The LLM judge can introduce evaluation bias.
- SQLite stores incident records, not live LangGraph checkpoints.
- The application is intended for demonstration and research,
  not production security operations.
- Confidential organizational security logs should not be used.

## Attribution

CyberSentinel AI is an extended and customized implementation
based on the open-source agent-orchestrator-soc project:

https://github.com/cd-aguilar/agent-orchestrator-soc

The original multi-agent SOC foundation is retained under its
original MIT license.

Custom extensions include cloud LLM migration, the interactive
dashboard, alert-aware chatbot, machine learning anomaly
detection, automated RAG evaluation, retrieval optimization,
SQLite persistence and additional automated tests.

The original README and license notices are preserved.

## License

MIT - see the LICENSE file.

## Live Application

[Launch CyberSentinel AI](https://cybersentinel-ai-aditya.streamlit.app)

