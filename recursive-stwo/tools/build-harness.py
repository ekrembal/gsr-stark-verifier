#!/usr/bin/env python3
"""Build observational instrumentation against the pinned Core interpreter."""
import subprocess
from paths import VERIFIER_ROOT as root, BITCOIN_SOURCE, BITCOIN_BUILD
assert subprocess.check_output(['git','-C',str(BITCOIN_SOURCE),'rev-parse','HEAD'],text=True).strip()=='ad6c16ff0214014023ff2a81504048a8850a1c1c', 'Wrong Core revision'
build=root/'build/harness';build.mkdir(parents=True,exist_ok=True)
s=(BITCOIN_SOURCE/'src/script/interpreter.cpp').read_text()
# Instrument only the Tapleaf 0xC2 loop, which executes the unrolled script: positions are unrolled offsets.
start=s.index('static bool EvalTapleaf0xC2Impl(')
head,body=s[:start],s[start:]
needle='            if (!executing && !(OP_IF <= opcode && opcode <= OP_ENDIF)) continue;'
assert body.count(needle)==1
body=body.replace(needle,needle+'''
            measurements.pc=op_begin-unrolled.begin();
            ++measurements.opcodes[static_cast<unsigned char>(opcode)];
            if(opcode==OP_SHA256 && stack.size()) measurements.sha256_bytes+=stack.Top().size();
''')
needle='            // Size limits\n            if (stack.size() + altstack.size() > MAX_TAPLEAF_0XC2_STACK_SIZE) {'
assert body.count(needle)==1
body=body.replace(needle,'''
            measurements.peak_entries=std::max<uint64_t>(measurements.peak_entries,stack.size()+altstack.size());
            measurements.peak_payload=std::max<uint64_t>(measurements.peak_payload,stack.GetTotalSize()+altstack.GetTotalSize());
            measurements.peak_element=std::max<uint64_t>(measurements.peak_element,std::max(stack.GetMaxElementSize(),altstack.GetMaxElementSize()));
'''+needle)
# The script's charges accumulate in `meter` and are deducted when it ends; a snapshot deducts them from a copy.
needle='            if (!meter.Fits()) return set_error(serror, SCRIPT_ERR_VAROP_COUNT);\n        }\n    } catch (...) {'
assert body.count(needle)==1
body=body.replace(needle,needle.split('\n')[0]+'''
            if(profile_opcodes) {
                varops::Budget copy{varops_budget.Remaining()};
                (void)meter.Spend(copy);
                const uint64_t cost=varops_budget.Remaining()-copy.Remaining();
                opcode_costs[static_cast<unsigned char>(opcode)]+=cost-execution_cost;
                execution_cost=cost;
                if(opcode==OP_SHA256) {
                    auto& digest=sha256_outputs.emplace_back();
                    std::copy_n(stack.Top().data(),digest.size(),digest.begin());
                }
            }
            while(stage_snapshots.size()<stage_ends.size() && static_cast<uint64_t>(pc-unrolled.begin())>=stage_ends[stage_snapshots.size()]) {
                varops::Budget remaining{varops_budget.Remaining()};
                (void)meter.Spend(remaining);
                stage_snapshots.emplace_back(measurements, remaining.Remaining());
            }
'''+'\n'.join(needle.split('\n')[1:]))
(build/'interpreter-instrumented.cpp').write_text(head+body)
cmd=['c++','-std=c++20','-O2','-g',str(root/'harness/meter.cpp'),'-o',str(build/'gsr-meter')]
for p in [build,BITCOIN_BUILD/'src',BITCOIN_SOURCE/'src',BITCOIN_SOURCE/'src/univalue/include',BITCOIN_SOURCE/'src/secp256k1/include']:cmd+=['-I'+str(p)]
# Dependants precede their dependencies; GNU ld resolves static archives in order.
for p in ['lib/libbitcoin_common.a','lib/libbitcoin_util.a','lib/libbitcoin_clientversion.a','lib/libbitcoin_consensus.a','lib/libbitcoin_crypto.a','src/secp256k1/lib/libsecp256k1.a','src/univalue/libunivalue.a']:cmd.append(str(BITCOIN_BUILD/p))
subprocess.run(cmd,check=True)
