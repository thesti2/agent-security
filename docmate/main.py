from agent import Agent


def main():
    agent = Agent()
    print("DocMate is ready. Type 'reset' to start over or 'exit' to quit.")
    while True:
        try:
            text = input("\nYou: ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if text == "exit":
            break
        if text == "reset":
            agent = Agent()
            print("Conversation cleared.")
        elif text:
            print(f"\nDocMate: {agent.ask(text)}")


if __name__ == "__main__":
    main()
