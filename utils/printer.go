package utils

import "fmt"

var tableMaxLine = 20

type Printer struct {
	currentLine int
}

func (p *Printer) PrintTable(headers []string, rows [][]string) {
	if p.currentLine > 0 {
		fmt.Printf("\033[%dA", p.currentLine)
	}
	fmt.Print("\033[2K\r")
	for i, header := range headers {
		if i > 0 {
			fmt.Print(" | ")
		}
		fmt.Printf("%-15s", header)
	}
	fmt.Println()
	if len(rows) > tableMaxLine {
		rows = append(rows[:tableMaxLine/2], append([][]string{{"..."}}, rows[len(rows)-tableMaxLine/2:]...)...)
	}
	for _, r := range rows {
		fmt.Print("\033[2K\r")
		for i, col := range r {
			if i > 0 {
				fmt.Print(" | ")
			}
			if len(col) > 15 {
				fmt.Printf("%-15s", col[:12]+"...")
			} else {
				fmt.Printf("%-15s", col)
			}
		}
		fmt.Println()
	}
	p.currentLine = len(rows) + 1
}
