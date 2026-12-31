import pathlib
import sys

# Put docmate/ on sys.path so tests can import the top-level modules (config, tools, agent).
sys.path.insert(0, str(pathlib.Path(__file__).parent))
