import argparse
import getpass
import sys

from backend import auth, case_store


def main():
    parser = argparse.ArgumentParser(
        description="Create an analyst account or reset its password."
    )
    parser.add_argument("username")
    args = parser.parse_args()

    case_store.initialize_storage()
    auth.init_auth_tables()

    password = getpass.getpass(
        f"Password (min {auth.MIN_PASSWORD_LENGTH} characters): "
    )
    repeat = getpass.getpass("Repeat password: ")

    if password != repeat:
        print("Error: passwords do not match.")
        return 1

    try:
        result = auth.create_or_update_user(args.username, password)
    except ValueError as error:
        print(f"Error: {error}")
        return 1


    print(f"Analyst account '{args.username}' {result}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())