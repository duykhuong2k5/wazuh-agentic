# Aggregate experiment data
# Based on manually reported ground truth

total_cases = 133
correct_fp = 87
remaining_fp = 17

FP_before = correct_fp + remaining_fp
TN_before = 0

FP_after = remaining_fp
TN_after = correct_fp

# Formula 1: False Positive Rate
FPR_before = FP_before / (FP_before + TN_before) * 100
FPR_after = FP_after / (FP_after + TN_after) * 100

# Formula 2: FP Reduction
FP_reduction = (FPR_before - FPR_after) / FPR_before * 100

print("=" * 55)
print("SOC AI AGENT - FP CLASSIFICATION EVALUATION")
print("=" * 55)
print(f"Total Cases        : {total_cases}")
print(f"FP Before          : {FP_before}")
print(f"TN Before          : {TN_before}")
print(f"FP After           : {FP_after}")
print(f"TN After           : {TN_after}")
print("-" * 55)
print(f"FPR Before AI      : {FPR_before:.2f}%")
print(f"FPR After AI       : {FPR_after:.2f}%")
print(f"FP Reduction      : {FP_reduction:.2f}%")
print("=" * 55)
print("Mode: AI proposal classification")
print("Not actual TheHive case suppression")
