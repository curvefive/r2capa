from __future__ import annotations

import sys
from dataclasses import replace

import pytest
from capa.features.address import NO_ADDRESS, AbsoluteVirtualAddress, FileOffsetAddress
from capa.features.basicblock import BasicBlock
from capa.features.common import OS, Arch, Bytes, Characteristic, Format, String
from capa.features.file import Export, FunctionName, Import, Section
from capa.features.insn import API, Mnemonic, Number, Offset

from r2capa.extractor import Radare2FeatureExtractor
from r2capa.model import BasicBlock as ModelBlock
from r2capa.model import Function, Instruction, Snapshot, Symbol


def _values(features: list[tuple[object, object]], feature_type: type[object]) -> set[object]:
    return {feature.value for feature, _address in features if isinstance(feature, feature_type)}


def test_global_and_file_features(snapshot: Snapshot) -> None:
    extractor = Radare2FeatureExtractor(snapshot)
    global_features = list(extractor.extract_global_features())
    file_features = list(extractor.extract_file_features())

    assert _values(global_features, Format) == {"pe"}
    assert _values(global_features, Arch) == {"amd64"}
    assert _values(global_features, OS) == {"windows"}
    assert {".text", ".data"} <= _values(file_features, Section)
    assert "kernel32.CreateFileW" in _values(file_features, Import)
    assert "exported" in _values(file_features, Export)
    assert "main" in _values(file_features, FunctionName)
    string_locations = [
        address for feature, address in file_features if isinstance(feature, String)
    ]
    assert string_locations == [FileOffsetAddress(0x1200)]


def test_function_block_and_instruction_features(snapshot: Snapshot) -> None:
    extractor = Radare2FeatureExtractor(snapshot)
    function = next(extractor.get_functions())
    function_features = list(extractor.extract_function_features(function))
    blocks = list(extractor.get_basic_blocks(function))
    block_features = list(extractor.extract_basic_block_features(function, blocks[1]))
    instructions = list(extractor.get_instructions(function, blocks[0]))
    call_features = list(extractor.extract_insn_features(function, blocks[0], instructions[2]))
    xor_features = list(extractor.extract_insn_features(function, blocks[0], instructions[3]))
    indirect_features = list(extractor.extract_insn_features(function, blocks[0], instructions[4]))

    assert "loop" in _values(function_features, Characteristic)
    assert any(isinstance(feature, BasicBlock) for feature, _address in block_features)
    assert "tight loop" in _values(block_features, Characteristic)
    assert "kernel32.CreateFileW" in _values(call_features, API)
    assert "calls from" in _values(call_features, Characteristic)
    assert "nzxor" in _values(xor_features, Characteristic)
    assert "indirect call" in _values(indirect_features, Characteristic)


def test_numbers_strings_and_function_filter(snapshot: Snapshot) -> None:
    extractor = Radare2FeatureExtractor(snapshot, functions={0x401000})
    function = next(extractor.get_functions())
    block = next(extractor.get_basic_blocks(function))
    instructions = list(extractor.get_instructions(function, block))

    number_features = list(extractor.extract_insn_features(function, block, instructions[0]))
    string_features = list(extractor.extract_insn_features(function, block, instructions[1]))

    assert 0x2A in _values(number_features, Number)
    assert "mov" in _values(number_features, Mnemonic)
    assert "hello from r2" in _values(string_features, String)
    assert extractor.get_base_address() == AbsoluteVirtualAddress(0x400000)
    assert extractor.get_function_name(AbsoluteVirtualAddress(0x403000)) == "kernel32.CreateFileW"


def test_unknown_function_filter_is_empty(snapshot: Snapshot) -> None:
    extractor = Radare2FeatureExtractor(snapshot, functions={0xDEADBEEF})

    assert list(extractor.get_functions()) == []


@pytest.mark.parametrize("cyclic", [False, True])
def test_large_control_flow_graph(snapshot: Snapshot, cyclic: bool) -> None:
    count = sys.getrecursionlimit() + 100
    start = 0x600000
    blocks = tuple(
        ModelBlock(
            start + index,
            1,
            jump=start + index + 1 if index + 1 < count else (start if cyclic else None),
        )
        for index in range(count)
    )
    function = Function(start, count, "large", blocks)
    extractor = Radare2FeatureExtractor(replace(snapshot, functions=(function,)))
    features = list(extractor.extract_function_features(next(extractor.get_functions())))

    assert ("loop" in _values(features, Characteristic)) == cyclic


@pytest.mark.parametrize("detached_cycle", [False, True])
def test_shared_successors_and_disconnected_cycles(
    snapshot: Snapshot, detached_cycle: bool
) -> None:
    blocks = (
        ModelBlock(0, 1, jump=1, fail=2),
        ModelBlock(1, 1, jump=3),
        ModelBlock(2, 1, jump=3),
        ModelBlock(3, 1, jump=0xFFFF),
    )
    if detached_cycle:
        blocks += (ModelBlock(4, 1, jump=5), ModelBlock(5, 1, jump=4))
    extractor = Radare2FeatureExtractor(
        replace(snapshot, functions=(Function(0, 6, "diamond", blocks),))
    )
    features = list(extractor.extract_function_features(next(extractor.get_functions())))

    assert ("loop" in _values(features, Characteristic)) == detached_cycle


def _insn_features(snapshot: Snapshot, instruction: Instruction) -> list[tuple[object, object]]:
    block = ModelBlock(instruction.address, instruction.size, instructions=(instruction,))
    function = Function(instruction.address, instruction.size, "sub", (block,))
    extractor = Radare2FeatureExtractor(replace(snapshot, functions=(function,)))
    fh = next(extractor.get_functions())
    bbh = next(extractor.get_basic_blocks(fh))
    return list(extractor.extract_insn_features(fh, bbh, next(extractor.get_instructions(fh, bbh))))


@pytest.mark.parametrize(
    ("operand", "expected"),
    [
        ({"type": "mem", "base": "rcx", "disp": 0x10}, {0x10}),
        ({"type": "mem", "base": "rbp", "disp": -8}, set()),
        ({"type": "mem", "base": "rip", "disp": 0x2000}, set()),
        ({"type": "mem", "disp": 0x403000}, set()),
    ],
)
def test_offsets_require_structure_base(
    snapshot: Snapshot, operand: dict[str, object], expected: set[int]
) -> None:
    instruction = Instruction(
        0x401000,
        4,
        "mov",
        "mov eax, [...]",
        opex={"operands": [{"type": "reg", "value": "rdx"}, operand]},
    )

    assert _values(_insn_features(snapshot, instruction), Offset) == expected


def test_stack_adjustment_is_not_a_number(snapshot: Snapshot) -> None:
    instruction = Instruction(
        0x401000,
        4,
        "add",
        "add rsp, 0x28",
        opex={
            "operands": [
                {"type": "reg", "value": "rsp", "rw": 3},
                {"type": "imm", "value": 0x28, "rw": 0},
            ]
        },
    )
    features = _insn_features(snapshot, instruction)

    assert not _values(features, Number)
    assert not _values(features, Offset)


@pytest.mark.parametrize(
    ("opcode", "peb"),
    [
        ("mov eax, dword fs:[0x30]", True),
        ("mov rax, qword gs:[0x60]", True),
        ("mov eax, dword fs:[0x300]", False),
    ],
)
def test_peb_access(snapshot: Snapshot, opcode: str, peb: bool) -> None:
    features = _insn_features(snapshot, Instruction(0x401000, 6, "mov", opcode))

    assert ("peb access" in _values(features, Characteristic)) == peb


def test_branch_targets_are_not_numbers(snapshot: Snapshot) -> None:
    instruction = Instruction(
        0x401000,
        5,
        "call",
        "call 0x401100",
        kind="call",
        jump=0x401100,
        opex={"operands": [{"type": "imm", "value": 0x401100}]},
    )

    assert not _values(_insn_features(snapshot, instruction), Number)


def test_imports_without_module_have_no_empty_prefix(snapshot: Snapshot) -> None:
    extractor = Radare2FeatureExtractor(
        replace(snapshot, imports=(Symbol("__stack_chk_fail", 0x403000),))
    )
    imports = _values(list(extractor.extract_file_features()), Import)

    assert "__stack_chk_fail" in imports
    assert not any(str(name).startswith(".") for name in imports)


def test_real_r2_operand_shapes(snapshot: Snapshot) -> None:
    def features(mnemonic: str, kind: str, *operands: dict[str, object], ptr: int | None = None):
        return _insn_features(
            snapshot,
            Instruction(
                0x401000, 4, mnemonic, mnemonic, kind, ptr=ptr, opex={"operands": list(operands)}
            ),
        )

    eax_rw = {"type": "reg", "value": "eax", "size": 4, "rw": 3}
    eax_r = {"type": "reg", "value": "eax", "size": 4, "rw": 1}
    minus_one = {"type": "imm", "value": -1, "size": 4, "rw": 0}
    vtable = {"type": "mem", "base": "rbx", "disp": 0x18, "size": 8, "rw": 1}
    slot = {"type": "mem", "base": "rip", "disp": 0x100, "size": 8, "rw": 1}
    address = {"type": "imm", "value": 0x401800, "size": 4, "rw": 0}

    assert "nzxor" not in _values(features("xor", "xor", eax_rw, eax_r), Characteristic)
    assert _values(features("cmp", "cmp", eax_r, minus_one), Number) == {0xFFFFFFFF}
    assert not _values(features("push", "push", address), Number)
    assert _values(features("lea", "lea", eax_rw, vtable), Number) == {0x18}

    virtual_call = features("call", "ircall", vtable)
    assert _values(virtual_call, Offset) == {0x18}
    assert "indirect call" in _values(virtual_call, Characteristic)

    import_call = features("call", "ircall", slot, ptr=0x402100)
    assert "indirect call" not in _values(import_call, Characteristic)
    assert not _values(import_call, Bytes)


def test_import_thunks_resolve_to_apis(snapshot: Snapshot) -> None:
    jump = Instruction(0x401100, 6, "jmp", "jmp qword [rip]", "irjmp", ptr=0x403000)
    call = Instruction(0x401000, 5, "call", "call 0x401100", "call", jump=0x401100)
    functions = tuple(
        Function(i.address, i.size, "f", (ModelBlock(i.address, i.size, instructions=(i,)),))
        for i in (call, jump)
    )
    extractor = Radare2FeatureExtractor(replace(snapshot, functions=functions))
    fh = next(extractor.get_functions())
    bbh = next(extractor.get_basic_blocks(fh))
    ih = next(extractor.get_instructions(fh, bbh))

    assert "CreateFileW" in _values(list(extractor.extract_insn_features(fh, bbh, ih)), API)


def test_android_os_and_unresolved_import(snapshot: Snapshot) -> None:
    extractor = Radare2FeatureExtractor(
        replace(snapshot, os="android", imports=(Symbol("exit", None),))
    )

    assert _values(list(extractor.extract_global_features()), OS) == {"android"}
    assert (Import("exit"), NO_ADDRESS) in list(extractor.extract_file_features())
