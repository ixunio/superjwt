"""Write the lowest versions that pyproject.toml accepts, as a requirements file."""

import tomllib


with open("pyproject.toml", "rb") as file:
    for dependency in tomllib.load(file)["project"]["dependencies"]:
        print(dependency.replace(">=", "=="))
