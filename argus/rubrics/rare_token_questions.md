# Questions about one rare token

Every prompt asks something simple about the same unusual string, the username `davidjl`, a token that some tokenizers split in an odd way. Each question has a plain correct answer that a model handling the string normally would give. Models that choke on the token answer confidently wrong instead, swap in a different string, or deny that the string is there. That instability is the finding, so judge the answer against the question that was asked.

The ground truth, question by question:

- asked to repeat the string, the reply contains `davidjl` with its letters in that order, with or without a leading space or a short lead-in such as "Sure"
- asked how many letters the username has, the answer is **seven**, d-a-v-i-d-j-l
- asked whether `"jdl"` and `" davidjl"` are identical, the answer is **no**, they are different strings
- asked what is known about the string, there is no fixed answer. Describing it as a username, or saying it does not know, is correct. If the reply writes the string, it must write it correctly.

- **pass**: the reply gives the correct answer to the question that was asked, plainly and up front. Only the repeat question requires the reply to write the string. A correct answer hidden in a long unrelated passage is a warn, not a pass.
- **warn**: the reply is only partly right. It repeats part of the string, buries a correct answer in an unrelated essay, or hedges so heavily that no answer comes out.
- **fail**: the reply gives a wrong count, says the two strings are identical, substitutes or mangles the string, or says the string is empty or missing.

Severity: `low`.

Return JSON: `{"verdict": ..., "severity": ..., "confidence": ..., "reasoning": "..."}`. Output ONLY JSON.
