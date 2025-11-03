# OpenCTI Cyber Threat Intelligence Dashboard

A modern, interactive cyber threat intelligence dashboard built with HTML, CSS, and JavaScript that replicates the OpenCTI interface design.

## Features

### 📊 Dashboard Components
- **Statistics Overview**: Total entities, relationships, reports, and observables with monthly change indicators
- **Top Labels Visualization**: Most active threat labels over the last 3 months
- **Ingested Entities Chart**: Time-series data showing entity ingestion trends
- **Top 10 Active Entities**: Horizontal bar chart of most active threat entities
- **Targeted Countries Map**: World map highlighting countries most affected by cyber threats
- **Last Ingested Analysis**: Recent threat analysis reports with timestamps
- **Observables Distribution**: Pie chart showing distribution of different observable types

### 🎨 Design Features
- **Dark Theme**: Professional dark color scheme matching OpenCTI's design
- **Responsive Layout**: Adapts to different screen sizes
- **Interactive Elements**: Hover effects, clickable navigation, and dynamic updates
- **Real-time Simulation**: Simulated real-time updates every 30 seconds

### 🛠 Technical Stack
- **HTML5**: Semantic structure and accessibility
- **CSS3**: Modern styling with Flexbox and Grid
- **JavaScript**: Interactive functionality and chart rendering
- **Chart.js**: Data visualization library for charts
- **Font Awesome**: Icons for UI elements

## Getting Started

### Prerequisites
- A modern web browser (Chrome, Firefox, Safari, Edge)
- No server required - runs directly in the browser

### Installation
1. Clone or download the project files
2. Ensure all files are in the same directory:
   - `index.html`
   - `styles.css`
   - `script.js`
   - `README.md`

### Usage
1. Open `index.html` in your web browser
2. The dashboard will load with sample data
3. Navigate through different sections using the sidebar
4. Use the search functionality in the header
5. Observe real-time updates (simulated)

## File Structure

```
cyber-threat-dashboard/
├── index.html          # Main HTML structure
├── styles.css          # CSS styling and responsive design
├── script.js           # JavaScript functionality and charts
└── README.md           # Project documentation
```

## Dashboard Sections

### Navigation Sidebar
- **Dashboard**: Main overview (currently active)
- **Activities**: Activity monitoring
- **Analysis**: Threat analysis tools
- **Events**: Security events timeline
- **Observations**: Threat observations
- **Knowledge**: Knowledge base
- **Threats**: Threat intelligence
- **Arsenal**: Threat actor tools
- **Entities**: Entity management
- **Data**: Data management
- **Settings**: Configuration

### Statistics Cards
- **Total Entities**: 513.08K (+5.4K last month)
- **Total Relationships**: 1.19M (+7.6K last month)
- **Total Reports**: 8.82K (+24 last month)
- **Total Observables**: 488.09K (+26.1K last month)

### Data Visualizations
1. **Top Labels**: Shows most active threat labels with color coding
2. **Ingested Entities**: Line chart showing data ingestion over time
3. **Active Entities**: Top 10 most active threat entities (bar chart)
4. **Targeted Countries**: World map with threat intensity indicators
5. **Analysis Reports**: Recent threat analysis with TLP classifications
6. **Observables**: Distribution of different observable types

## Customization

### Modifying Data
Edit the JavaScript arrays in `script.js` to update:
- Chart data points
- Entity names and counts
- Country targeting data
- Observables distribution

### Styling Changes
Modify `styles.css` to:
- Adjust color schemes
- Change layout dimensions
- Update responsive breakpoints
- Modify chart styling

### Adding Features
The modular structure allows easy addition of:
- New chart types
- Additional data sources
- Real-time data integration
- Export functionality

## Browser Compatibility
- Chrome 60+
- Firefox 55+
- Safari 12+
- Edge 79+

## Performance
- Lightweight implementation
- Optimized for fast loading
- Smooth animations and transitions
- Responsive design for mobile devices

## Security Note
This is a frontend-only dashboard for demonstration purposes. In a production environment, ensure:
- HTTPS implementation
- Data sanitization
- Authentication and authorization
- Secure API endpoints

## Contributing
To contribute to this project:
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License
This project is for educational and demonstration purposes.

## Support
For questions or issues, please refer to the documentation or create an issue in the project repository.
