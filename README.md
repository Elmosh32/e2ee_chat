# e2ee_chat — End-to-End Encrypted Chat (Python)

A client-server chat system written in **Python**, structured around a custom protocol layer, shared security/helper utilities, an interactive console client, and a server with persistence.

## Project Structure

```text
e2ee_chat-main/
├── constants.py              # Shared protocol/application constants
├── protocol/
│   └── protocol.py           # Message framing, serialization, and protocol logic
├── client/
│   ├── chat_console.py       # Interactive CLI / console interface
│   ├── client.py             # Client connection & messaging entry logic
│   ├── client_manager.py     # Session state, crypto flow, and client orchestration
│   └── registered_clients.py # Tracking known/registered peers
├── server/
│   ├── server.py             # TCP/socket server and request dispatching
│   ├── db.py                 # Database access and persistence layer
│   └── user.py               # User model/representation
└── utils/
    ├── helpers.py            # General helper functions
    └── security.py           # Cryptographic primitives and key/cipher utilities
```text
Introduction to Cyber Security (20940) MMN-16
