#!/bin/bash -e

DB_URL=""
usage() {
    echo "Usage: $0 -u <DATABASE_URL> [flags]"
    echo "Options:"
    echo "  -u, --url       Specify the database URL"
    echo "  -h, --help      Show this help message"
}

# Parse arguments
while [[ "$#" -gt 0 ]]; do
    case $1 in
        -u|--url) DB_URL="$2"; shift ;;
        -h|--help)
            usage;
            exit 0
            ;;
        *)
            echo "Unknown parameter passed: $1"
            exit 1
            ;;
    esac
    shift
done


# Check if DB_URL is set
if [ -z "$DB_URL" ]; then
    echo "Error: Database URL not provided."
    usage
    exit 1
fi

echo "Running migration refresh on $DB_URL..."
sea-orm-cli migrate refresh -u "$DB_URL"

echo "Generating entities from $DB_URL..."
sea-orm-cli generate entity -u "$DB_URL" -o src/win64/entities

echo "Done."
