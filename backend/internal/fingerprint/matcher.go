package fingerprint

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var conditionPattern = regexp.MustCompile(`(?i)([a-z_]+)\s*(==|!=|~=|>=|<=|=)\s*(?:"((?:\\+["\\]|\\[^"\\]|[^"\\])*)"|([^\s&|()]+))`)

func evaluateExpression(expression string, observation Observation) (bool, []string, error) {
	matches := conditionPattern.FindAllStringSubmatchIndex(expression, -1)
	if len(matches) == 0 {
		return false, nil, fmt.Errorf("未命中合法指纹条件")
	}
	replaced := expression
	matchedFields := make([]string, 0)
	for index := len(matches) - 1; index >= 0; index-- {
		match := matches[index]
		field := strings.ToLower(expression[match[2]:match[3]])
		operator := expression[match[4]:match[5]]
		value := ""
		if match[6] >= 0 {
			value = expression[match[6]:match[7]]
		} else {
			value = expression[match[8]:match[9]]
		}
		value = strings.ReplaceAll(value, `\"`, `"`)
		source, sourceInt, ok := observationValue(observation, field)
		if !ok {
			return false, nil, fmt.Errorf("不支持的指纹字段 %s", field)
		}
		passed, err := evaluateCondition(source, sourceInt, operator, value)
		if err != nil {
			return false, nil, err
		}
		if passed {
			matchedFields = append(matchedFields, field)
		}
		replacement := "F"
		if passed {
			replacement = "T"
		}
		replaced = replaced[:match[0]] + replacement + replaced[match[1]:]
	}
	ok, err := evaluateBoolean(replaced)
	if err != nil {
		return false, nil, err
	}
	if !ok {
		return false, nil, nil
	}
	return true, uniqueStrings(matchedFields), nil
}

func evaluateCondition(source string, sourceInt int, operator, expected string) (bool, error) {
	source = strings.ToLower(strings.TrimSpace(source))
	expected = strings.ToLower(strings.TrimSpace(expected))
	switch operator {
	case "=":
		return strings.Contains(source, expected), nil
	case "!=":
		return !strings.Contains(source, expected), nil
	case "==":
		return source == expected, nil
	case "~=":
		matched, err := regexp.MatchString(expected, source)
		if err != nil {
			return false, fmt.Errorf("非法正则表达式: %w", err)
		}
		return matched, nil
	case ">=":
		value, err := strconv.Atoi(expected)
		if err != nil {
			return false, fmt.Errorf("比较值不是整数: %s", expected)
		}
		return sourceInt >= value, nil
	case "<=":
		value, err := strconv.Atoi(expected)
		if err != nil {
			return false, fmt.Errorf("比较值不是整数: %s", expected)
		}
		return sourceInt <= value, nil
	default:
		return false, fmt.Errorf("不支持的比较操作符 %s", operator)
	}
}

type boolParser struct {
	input string
	index int
}

func evaluateBoolean(expression string) (bool, error) {
	expression = strings.Join(strings.Fields(expression), "")
	expression = strings.ReplaceAll(expression, "&&", "&")
	expression = strings.ReplaceAll(expression, "||", "|")
	parser := &boolParser{input: expression}
	value, err := parser.parseOr()
	if err != nil {
		return false, err
	}
	if parser.index != len(parser.input) {
		return false, fmt.Errorf("布尔表达式剩余无效内容: %s", parser.input[parser.index:])
	}
	return value, nil
}

func (p *boolParser) parseOr() (bool, error) {
	value, err := p.parseAnd()
	if err != nil {
		return false, err
	}
	for p.peek() == '|' {
		p.index++
		right, err := p.parseAnd()
		if err != nil {
			return false, err
		}
		value = value || right
	}
	return value, nil
}

func (p *boolParser) parseAnd() (bool, error) {
	value, err := p.parseUnary()
	if err != nil {
		return false, err
	}
	for p.peek() == '&' {
		p.index++
		right, err := p.parseUnary()
		if err != nil {
			return false, err
		}
		value = value && right
	}
	return value, nil
}

func (p *boolParser) parseUnary() (bool, error) {
	switch p.peek() {
	case '!':
		p.index++
		value, err := p.parseUnary()
		return !value, err
	case '(':
		p.index++
		value, err := p.parseOr()
		if err != nil {
			return false, err
		}
		if p.peek() != ')' {
			return false, fmt.Errorf("布尔表达式括号不匹配")
		}
		p.index++
		return value, nil
	case 'T':
		p.index++
		return true, nil
	case 'F':
		p.index++
		return false, nil
	default:
		return false, fmt.Errorf("无法解析布尔表达式位置 %d", p.index)
	}
}

func (p *boolParser) peek() byte {
	if p.index >= len(p.input) {
		return 0
	}
	return p.input[p.index]
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}
