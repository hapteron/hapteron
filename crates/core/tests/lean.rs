//! Questions with the answers of the Lean rules. `lake exe judge` in `lean/` gives these answers.

#[allow(dead_code)]
#[path = "../examples/judge.rs"]
mod judge;

#[test]
fn same_answers_as_the_rules() {
    let (mut yes, mut no) = (0, 0);
    for (i, line) in include_str!("questions.txt").lines().enumerate() {
        let (expected, question) = line.split_once(' ').expect("an answer and a question");
        assert_eq!(judge::answer(question), expected, "line {}", i + 1);
        // a proof is right or not, a stream has one digit for each frame, and the others have an answer or none
        let digits = question.starts_with("proof") || question.starts_with("stream");
        if if digits { expected.contains('0') } else { expected == "-" } { no += 1 } else { yes += 1 }
    }
    assert!(yes > 200 && no > 200, "{yes} times yes and {no} times no do not show much");
}
