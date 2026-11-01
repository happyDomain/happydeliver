export function getScoreColorClass(percentage: number): string {
    if (percentage >= 85) return "success";
    if (percentage >= 50) return "warning";
    return "danger";
}

const gradeOrder = ["A+", "A", "B", "C", "D", "E", "F"];

/**
 * The worst of the grades given, the one a page sums its sections up with: a domain is only
 * as deliverable as its weakest part. Grades left undefined (a section not graded) are
 * skipped; undefined when none is left.
 */
export function lowestGrade(grades: (string | undefined)[]): string | undefined {
    let lowest: string | undefined;
    for (const grade of grades) {
        if (!grade || !gradeOrder.includes(grade)) continue;
        if (!lowest || gradeOrder.indexOf(grade) > gradeOrder.indexOf(lowest)) lowest = grade;
    }
    return lowest;
}
