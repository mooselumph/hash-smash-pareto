"""Circuit bounds for indexed memory in collision-gates-v3."""

from scripts import reference_operation_gate_caps_v6 as reference_caps

TABLE = "addressed_memory_caps"
WORD_BITS = 256
BULK_OPERATIONS = {"memory_copy", "memory_fill"}
DEREFERENCE_OPERATIONS = {"load_unsigned", "load_signed", "store"}
RETIRED_WORD_OPERATIONS = {"one-word-load256", "one-word-store256"}


def read_gates(words: int, width: int) -> int:
    return 3 * width * (words - 1)


def write_gates(words: int, width: int) -> int:
    return 2 * (words - 1) + 3 * width * words


def resolve(cap: dict, operation_caps: dict) -> int:
    """Resolve a cap for an aligned word operation or a published Wasm/C lowering."""
    name = cap["name"]
    address_bits = cap["address_bits"]
    width = cap["width"]
    if type(address_bits) is not int or not 0 <= address_bits <= WORD_BITS:
        raise ValueError("address_bits must be an integer from 0 to 256")
    words = 1 << address_bits

    if name in {"read", "write"}:
        if type(width) is not int or not 1 <= width <= WORD_BITS:
            raise ValueError("word access width must be an integer from 1 to 256")
        price = read_gates if name == "read" else write_gates
        return price(words, width)

    read = read_gates(words, WORD_BITS)
    write = write_gates(words, WORD_BITS)
    dereferences = operation_caps["c_fixed_width_operators"]["pointer_dereference_caps_by_width"]
    if name in DEREFERENCE_OPERATIONS:
        if type(width) is not int or str(width) not in dereferences:
            raise ValueError("dereference width must be 8, 16, 32 or 64")
        overhead = dereferences[str(width)]
        reads = overhead["oracle_reads_max"] * read
        writes = overhead["oracle_writes_max"] * write if name == "store" else 0
        return overhead[name] + reads + writes

    if name in BULK_OPERATIONS:
        if width is not None:
            raise ValueError("bulk memory access width must be null")
        maximum = cap["max_bytes"]
        if type(maximum) is not int or not 0 <= maximum < 1 << 32:
            raise ValueError("max_bytes must be a nonnegative 32-bit integer")
        word_bytes = WORD_BITS // 8
        if maximum > words * word_bytes:
            raise ValueError("max_bytes exceeds the addressed memory region")
        bulk = reference_caps.bulk_memory_caps(maximum, dereferences, operation_caps["integer_caps_by_width"])
        # At most ceil(n/32) body words plus two partial destinations. Each copy
        # destination can read two source words. A partial destination also reads
        # its old word for the masked merge. Every destination costs one write.
        destinations = bulk["maximum_word_iterations"] + 2
        source_reads = 2 * destinations if name == "memory_copy" else 0
        return bulk[f"{name}_cap"] + (source_reads + 2) * read + destinations * write

    raise ValueError("unknown addressed memory operation")
