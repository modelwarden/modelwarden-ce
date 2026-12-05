use chrono::{DateTime, Datelike, Timelike};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ActivityHeatmap {
    pub grid: [[u64; 24]; 7],
    pub max_value: u64,
}

pub fn update_heatmap(grid: &mut [[u64; 24]; 7], timestamp_iso: &str) {
    let dt = match DateTime::parse_from_rfc3339(timestamp_iso) {
        Ok(dt) => dt,
        Err(_) => return,
    };
    let day = dt.weekday().num_days_from_monday() as usize;
    let hour = dt.hour() as usize;
    if day < 7 && hour < 24 {
        grid[day][hour] += 1;
    }
}

pub fn get_heatmap(grid: &[[u64; 24]; 7]) -> ActivityHeatmap {
    let mut max_value = 0u64;
    for row in grid {
        for cell in row {
            if *cell > max_value {
                max_value = *cell;
            }
        }
    }
    ActivityHeatmap {
        grid: *grid,
        max_value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_timestamp_assigns_correct_day_hour() {
        let mut grid = [[0u64; 24]; 7];
        // 2026-05-18 is a Monday
        update_heatmap(&mut grid, "2026-05-18T14:30:00Z");
        assert_eq!(grid[0][14], 1, "Monday(0) 14:00 should be 1");
    }

    #[test]
    fn multiple_events_same_cell_increment() {
        let mut grid = [[0u64; 24]; 7];
        update_heatmap(&mut grid, "2026-05-18T14:30:00Z");
        update_heatmap(&mut grid, "2026-05-18T14:45:00Z");
        assert_eq!(grid[0][14], 2);
    }

    #[test]
    fn max_value_calculation() {
        let mut grid = [[0u64; 24]; 7];
        grid[0][0] = 5;
        grid[3][12] = 10;
        grid[6][23] = 3;
        let hm = get_heatmap(&grid);
        assert_eq!(hm.max_value, 10);
    }

    #[test]
    fn invalid_timestamp_no_panic() {
        let mut grid = [[0u64; 24]; 7];
        update_heatmap(&mut grid, "not-a-timestamp");
        assert_eq!(grid[0][0], 0);
    }
}
