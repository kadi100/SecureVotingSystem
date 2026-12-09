import admin
import auth
import voting


def main() -> None:
    while True:
        print("\n" + "=" * 48)
        print("       SECURE CLASSROOM VOTING SYSTEM")
        print("=" * 48)
        print("  [1] Student Login & Get Token")
        print("  [2] Cast a Vote")
        print("  [3] Admin Panel & Tally Results")
        print("  [0] Exit")
        print("=" * 48)

        choice = input("Select an option: ").strip()

        if choice == "1":
            auth.run_cli()
        elif choice == "2":
            voting.run_cli()
        elif choice == "3":
            admin.run_cli()
        elif choice == "0":
            print("\n" + "-" * 48)
            print("Exiting system. Goodbye!")
            print("-" * 48 + "\n")
            break
        else:
            print("\n[!] Invalid option. Please enter 0, 1, 2, or 3.")


if __name__ == "__main__":
    main()