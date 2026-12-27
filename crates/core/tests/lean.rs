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
        if expected.contains(['0', '-']) { no += 1 } else { yes += 1 }
    }
    assert!(yes > 200 && no > 200, "{yes} times yes and {no} times no do not show much");
}
